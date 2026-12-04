// Package files mirrors individual files fetched from arbitrary URLs
// (tokenizer encodings, vocabularies, licence texts) into named
// collections served at /files/<collection>/<path>, so clients inside a
// restricted network can fetch them from this server.
package files

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"ladon/internal/certs"
	"ladon/internal/lockfile"
	"ladon/internal/storage"
)

// Entry is one mirrored file.
type Entry struct {
	Path        string    `json:"path"`
	URL         string    `json:"url"`
	Hash        string    `json:"hash"` // blob sha256
	Size        int64     `json:"size"`
	ContentType string    `json:"contentType,omitempty"`
	ETag        string    `json:"etag,omitempty"`
	FetchedAt   time.Time `json:"fetchedAt"`
	// CacheKey is sha1(URL): the file name tiktoken uses in its cache dir.
	CacheKey string `json:"cacheKey"`
}

type collection struct {
	Name  string           `json:"name"`
	Files map[string]Entry `json:"files"`
}

// Errors.
var (
	ErrNotFound    = errors.New("file not found")
	ErrInvalidName = errors.New("collection and path may contain letters, digits, dots, dashes, underscores and slashes")
	ErrInvalidURL  = errors.New("url must be absolute http(s)")
	ErrUpstream    = errors.New("upstream error")
)

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// Store manages collections under root.
type Store struct {
	root   string
	blobs  storage.Storage
	client *http.Client
	mu     sync.Mutex
}

// New creates a store at root (created on demand).
func New(root string, blobs storage.Storage) *Store {
	return &Store{root: root, blobs: blobs, client: certs.Client(0)}
}

// CleanPath validates and normalises a file path inside a collection.
func CleanPath(p string) (string, error) {
	p = strings.TrimPrefix(path.Clean("/"+strings.TrimSpace(p)), "/")
	if p == "" || p == "." || strings.Contains(p, "..") {
		return "", ErrInvalidName
	}
	for _, seg := range strings.Split(p, "/") {
		if !nameRe.MatchString(seg) {
			return "", ErrInvalidName
		}
	}
	return p, nil
}

func (s *Store) indexPath(name string) string { return filepath.Join(s.root, name+".json") }

func (s *Store) load(name string) (*collection, error) {
	if !nameRe.MatchString(name) {
		return nil, ErrInvalidName
	}
	c := &collection{Name: name, Files: map[string]Entry{}}
	data, err := os.ReadFile(s.indexPath(name))
	if err != nil {
		if os.IsNotExist(err) {
			return c, nil
		}
		return nil, err
	}
	if err := json.Unmarshal(data, c); err != nil {
		return nil, err
	}
	if c.Files == nil {
		c.Files = map[string]Entry{}
	}
	return c, nil
}

func (s *Store) save(c *collection) error {
	if err := os.MkdirAll(s.root, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.indexPath(c.Name) + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, s.indexPath(c.Name))
}

func (s *Store) lock(name string) func() {
	unlock, err := lockfile.Lock(filepath.Join(s.root, ".locks", name+".lock"))
	s.mu.Lock()
	return func() {
		s.mu.Unlock()
		if err == nil {
			unlock()
		}
	}
}

// Collections lists collection names.
func (s *Store) Collections() []string {
	entries, _ := os.ReadDir(s.root)
	var out []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") {
			out = append(out, strings.TrimSuffix(e.Name(), ".json"))
		}
	}
	sort.Strings(out)
	return out
}

// List returns the files of a collection.
func (s *Store) List(name string) ([]Entry, error) {
	c, err := s.load(name)
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(c.Files))
	for _, e := range c.Files {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

// Get returns one entry.
func (s *Store) Get(name, p string) (Entry, bool) {
	p, err := CleanPath(p)
	if err != nil {
		return Entry{}, false
	}
	c, err := s.load(name)
	if err != nil {
		return Entry{}, false
	}
	e, ok := c.Files[p]
	return e, ok
}

// CacheKey returns sha1(url), the name tiktoken gives the file in its cache.
func CacheKey(rawURL string) string {
	sum := sha1.Sum([]byte(rawURL))
	return hex.EncodeToString(sum[:])
}

// Fetch downloads rawURL into collection/p (conditionally when already
// present) and returns the entry and whether the content changed.
func (s *Store) Fetch(ctx context.Context, name, p, rawURL string) (Entry, bool, error) {
	p, err := CleanPath(p)
	if err != nil {
		return Entry{}, false, err
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return Entry{}, false, ErrInvalidURL
	}
	unlock := s.lock(name)
	defer unlock()
	c, err := s.load(name)
	if err != nil {
		return Entry{}, false, err
	}
	cur, have := c.Files[p]
	if have && cur.Hash != "" {
		if ok, _ := s.blobs.Exists(ctx, cur.Hash); !ok {
			have = false
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return Entry{}, false, err
	}
	req.Header.Set("User-Agent", "ladon/1.0 (file mirror)")
	if have && cur.URL == u.String() && cur.ETag != "" {
		req.Header.Set("If-None-Match", cur.ETag)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return Entry{}, false, fmt.Errorf("%w: %v", ErrUpstream, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified && have {
		cur.FetchedAt = time.Now().UTC()
		c.Files[p] = cur
		_ = s.save(c)
		return cur, false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return Entry{}, false, fmt.Errorf("%w: %s returned %d", ErrUpstream, u.Host, resp.StatusCode)
	}
	hash, n, err := s.blobs.StoreReader(ctx, resp.Body)
	if err != nil {
		return Entry{}, false, fmt.Errorf("%w: %v", ErrUpstream, err)
	}
	if resp.ContentLength > 0 && n != resp.ContentLength {
		return Entry{}, false, fmt.Errorf("%w: short read from %s", ErrUpstream, u.Host)
	}
	e := Entry{Path: p, URL: u.String(), Hash: hash, Size: n, ContentType: resp.Header.Get("Content-Type"), ETag: resp.Header.Get("ETag"), FetchedAt: time.Now().UTC(), CacheKey: CacheKey(u.String())}
	changed := !have || cur.Hash != hash
	c.Files[p] = e
	if err := s.save(c); err != nil {
		return Entry{}, false, err
	}
	return e, changed, nil
}

// Remove deletes an entry (the blob is left to garbage collection).
func (s *Store) Remove(name, p string) error {
	p, err := CleanPath(p)
	if err != nil {
		return err
	}
	unlock := s.lock(name)
	defer unlock()
	c, err := s.load(name)
	if err != nil {
		return err
	}
	if _, ok := c.Files[p]; !ok {
		return ErrNotFound
	}
	delete(c.Files, p)
	if len(c.Files) == 0 {
		return os.Remove(s.indexPath(name))
	}
	return s.save(c)
}

// Serve writes the mirrored file to w.
func (s *Store) Serve(ctx context.Context, w http.ResponseWriter, r *http.Request, name, p string) error {
	e, ok := s.Get(name, p)
	if !ok {
		return ErrNotFound
	}
	f, err := s.blobs.Open(ctx, e.Hash)
	if err != nil {
		return ErrNotFound
	}
	defer f.Close()
	if e.ContentType != "" {
		w.Header().Set("Content-Type", e.ContentType)
	} else {
		w.Header().Set("Content-Type", "application/octet-stream")
	}
	w.Header().Set("ETag", `"`+e.Hash+`"`)
	w.Header().Set("X-Source-URL", e.URL)
	w.Header().Set("Cache-Control", "public, max-age=3600")
	http.ServeContent(w, r, path.Base(e.Path), e.FetchedAt, f)
	return nil
}

// Blobs returns every blob hash referenced by any collection (for GC).
func (s *Store) Blobs() []string {
	var out []string
	for _, name := range s.Collections() {
		c, err := s.load(name)
		if err != nil {
			continue
		}
		for _, e := range c.Files {
			if e.Hash != "" {
				out = append(out, e.Hash)
			}
		}
	}
	return out
}
