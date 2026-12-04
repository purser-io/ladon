// Package remote implements pull-through caching of upstream HuggingFace
// compatible hubs (pull-through "remote repositories").
//
// Each configured remote owns a cache directory holding repositories that
// mirror the upstream: metadata (commit id, file list) is refreshed on a
// TTL, and files are fetched on first request, stored in the shared blob
// store and linked into the cache tree so later requests never leave the
// server.
package remote

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"ladon/internal/certs"
	"ladon/internal/lockfile"
	"ladon/internal/repo"
	"ladon/internal/storage"
)

// Remote types.
const (
	TypeHuggingFace = "huggingface"
	TypeAPT         = "apt"
	TypePyPI        = "pypi"
)

// Config describes one upstream.
type Config struct {
	Name string `json:"name"`
	// Type selects the protocol: "huggingface" (default) or "apt".
	Type    string `json:"type"`
	URL     string `json:"url"`
	Token   string `json:"token,omitempty"`
	Enabled bool   `json:"enabled"`
	// Offline serves only what is already cached and never contacts the
	// upstream; set on remotes imported into an air-gapped instance.
	Offline     bool   `json:"offline"`
	Description string `json:"description,omitempty"`
	MetadataTTL int    `json:"metadataTTL"` // seconds; 0 means default
	Priority    int    `json:"priority"`    // lower is tried first
	// SyncInterval schedules a full cache refresh every N seconds (0 = off).
	SyncInterval int `json:"syncInterval"`
	// SyncPrefetch re-downloads previously cached files when a scheduled or
	// manual sync finds that the upstream changed (model remotes only).
	SyncPrefetch bool `json:"syncPrefetch"`
	// Mirror turns an APT remote into a full mirror: every package of the
	// selected suites is downloaded on sync instead of only on request.
	Mirror    *APTMirror `json:"mirror,omitempty"`
	CreatedAt time.Time  `json:"createdAt"`
	UpdatedAt time.Time  `json:"updatedAt"`
}

// Public returns the config without the upstream token.
func (c Config) Public() map[string]interface{} {
	return map[string]interface{}{
		"name":         c.Name,
		"type":         c.Kind(),
		"url":          c.URL,
		"tokenSet":     c.Token != "",
		"enabled":      c.Enabled,
		"offline":      c.Offline,
		"description":  c.Description,
		"metadataTTL":  c.ttl().Seconds(),
		"priority":     c.Priority,
		"syncInterval": c.SyncInterval,
		"syncPrefetch": c.SyncPrefetch,
		"mirror":       c.Mirror,
		"createdAt":    c.CreatedAt,
		"updatedAt":    c.UpdatedAt,
	}
}

// Kind returns the normalised type.
func (c Config) Kind() string {
	if c.Type == "" {
		return TypeHuggingFace
	}
	return c.Type
}

// IsHuggingFace reports whether the remote speaks the Hub API.
func (c Config) IsHuggingFace() bool { return c.Kind() == TypeHuggingFace }

func (c Config) ttl() time.Duration {
	if c.MetadataTTL <= 0 {
		return 10 * time.Minute
	}
	return time.Duration(c.MetadataTTL) * time.Second
}

// Errors.
var (
	ErrNotFound      = errors.New("remote not found")
	ErrExists        = errors.New("remote already exists")
	ErrInvalidName   = errors.New("invalid remote name")
	ErrInvalidURL    = errors.New("invalid remote url")
	ErrInvalidType   = errors.New("remote type must be huggingface, apt or pypi")
	ErrInvalidSync   = errors.New("sync interval must be 0 (off) or at least 60 seconds")
	ErrInvalidMirror = errors.New("invalid mirror settings")
	ErrUpstream      = errors.New("upstream error")
	ErrNoMatch       = errors.New("repository not found on any remote")
)

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// Store persists remote configs in remotes.json.
type Store struct {
	path  string
	mu    sync.RWMutex
	items map[string]Config
	stamp string
}

func (s *Store) fileStamp() string {
	st, err := os.Stat(s.path)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%d:%d", st.ModTime().UnixNano(), st.Size())
}

// refresh reloads remotes.json when another process changed it.
func (s *Store) refresh() {
	s.mu.RLock()
	stale := s.stamp != s.fileStamp()
	s.mu.RUnlock()
	if !stale {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stamp != s.fileStamp() {
		_ = s.load()
	}
}

func (s *Store) load() error {
	s.items = map[string]Config{}
	data, err := os.ReadFile(s.path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if len(data) > 0 {
		var list []Config
		if err := json.Unmarshal(data, &list); err != nil {
			return fmt.Errorf("parse remotes.json: %w", err)
		}
		for _, c := range list {
			s.items[c.Name] = c
		}
	}
	s.stamp = s.fileStamp()
	return nil
}

func (s *Store) write(fn func() error) error {
	unlock, err := lockfile.Lock(filepath.Join(filepath.Dir(s.path), ".locks", "remotes.lock"))
	if err == nil {
		defer unlock()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stamp != s.fileStamp() {
		if err := s.load(); err != nil {
			return err
		}
	}
	return fn()
}

// NewStore loads remotes.json from dir.
func NewStore(dir string) (*Store, error) {
	s := &Store{path: filepath.Join(dir, "remotes.json"), items: map[string]Config{}}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) save() error {
	list := s.sorted()
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(s.path+".tmp", data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(s.path+".tmp", s.path); err != nil {
		return err
	}
	s.stamp = s.fileStamp()
	return nil
}

func (s *Store) sorted() []Config {
	list := make([]Config, 0, len(s.items))
	for _, c := range s.items {
		list = append(list, c)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Priority != list[j].Priority {
			return list[i].Priority < list[j].Priority
		}
		return list[i].Name < list[j].Name
	})
	return list
}

// List returns all remotes ordered by priority.
func (s *Store) List() []Config {
	s.refresh()
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sorted()
}

// Get returns one remote.
func (s *Store) Get(name string) (Config, error) {
	s.refresh()
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.items[name]
	if !ok {
		return Config{}, ErrNotFound
	}
	return c, nil
}

// Validate checks name and URL.
func Validate(c *Config) error {
	c.Name = strings.TrimSpace(c.Name)
	if !nameRe.MatchString(c.Name) {
		return ErrInvalidName
	}
	c.Type = strings.ToLower(strings.TrimSpace(c.Type))
	if c.Type == "" {
		c.Type = TypeHuggingFace
	}
	if c.Type != TypeHuggingFace && c.Type != TypeAPT && c.Type != TypePyPI {
		return ErrInvalidType
	}
	c.URL = strings.TrimRight(strings.TrimSpace(c.URL), "/")
	u, err := url.Parse(c.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ErrInvalidURL
	}
	if c.SyncInterval < 0 || (c.SyncInterval > 0 && c.SyncInterval < 60) {
		return ErrInvalidSync
	}
	if c.Mirror != nil {
		if c.Type != TypeAPT {
			return fmt.Errorf("%w: mirror settings apply to apt remotes only", ErrInvalidMirror)
		}
		if err := c.Mirror.normalise(); err != nil {
			return err
		}
	}
	return nil
}

// APTMirror selects what a mirroring APT remote downloads.
type APTMirror struct {
	// Suites are distribution names under dists/ (jammy, jammy-updates, ...),
	// or, with Flat, directories holding a flat repository's Release file
	// (ubuntu2204/x86_64). Use "." for a flat repository at the remote root.
	Suites []string `json:"suites"`
	Flat   bool     `json:"flat,omitempty"`
	// Components to mirror; empty means every component the Release lists.
	Components []string `json:"components,omitempty"`
	// Architectures to mirror (default amd64). Architecture-independent
	// packages listed in those indexes are always included.
	Architectures []string `json:"architectures,omitempty"`
	// KeepKernels keeps only the newest N kernel ABIs per kernel line
	// (linux-image-5.15.0-91-generic and friends). 0 keeps all.
	KeepKernels int `json:"keepKernels,omitempty"`
	// KeepVersions keeps only the newest N versions of each package. 0 keeps all.
	KeepVersions int `json:"keepVersions,omitempty"`
	// Concurrency is the number of parallel downloads (default 6, max 32).
	Concurrency int `json:"concurrency,omitempty"`
}

var mirrorTokenRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/+-]{0,127}$`)

func (m *APTMirror) normalise() error {
	clean := func(in []string) ([]string, error) {
		var out []string
		seen := map[string]bool{}
		for _, s := range in {
			s = strings.Trim(strings.TrimSpace(s), "/")
			if s == "" {
				s = "."
			}
			if s != "." && (!mirrorTokenRe.MatchString(s) || strings.Contains(s, "..")) {
				return nil, fmt.Errorf("%w: invalid name %q", ErrInvalidMirror, s)
			}
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
		return out, nil
	}
	var err error
	if m.Suites, err = clean(m.Suites); err != nil {
		return err
	}
	if len(m.Suites) == 0 {
		return fmt.Errorf("%w: at least one suite is required", ErrInvalidMirror)
	}
	for _, s := range m.Suites {
		if s == "." && !m.Flat {
			return fmt.Errorf("%w: \".\" is only valid for flat repositories", ErrInvalidMirror)
		}
	}
	if m.Components, err = clean(m.Components); err != nil {
		return err
	}
	if m.Architectures, err = clean(m.Architectures); err != nil {
		return err
	}
	if len(m.Architectures) == 0 {
		m.Architectures = []string{"amd64"}
	}
	if m.KeepKernels < 0 || m.KeepVersions < 0 {
		return fmt.Errorf("%w: retention counts cannot be negative", ErrInvalidMirror)
	}
	if m.Concurrency <= 0 {
		m.Concurrency = 6
	}
	if m.Concurrency > 32 {
		m.Concurrency = 32
	}
	return nil
}

// Create adds a remote.
func (s *Store) Create(c Config) (Config, error) {
	if err := Validate(&c); err != nil {
		return Config{}, err
	}
	err := s.write(func() error {
		if _, ok := s.items[c.Name]; ok {
			return ErrExists
		}
		now := time.Now().UTC()
		c.CreatedAt, c.UpdatedAt = now, now
		s.items[c.Name] = c
		return s.save()
	})
	return c, err
}

// Update replaces fields of an existing remote. An empty Token keeps the old one.
func (s *Store) Update(name string, c Config) (Config, error) {
	err := s.write(func() error {
		cur, ok := s.items[name]
		if !ok {
			return ErrNotFound
		}
		c.Name = name
		if err := Validate(&c); err != nil {
			return err
		}
		if c.Token == "" {
			c.Token = cur.Token
		}
		c.CreatedAt = cur.CreatedAt
		c.UpdatedAt = time.Now().UTC()
		s.items[name] = c
		return s.save()
	})
	return c, err
}

// Delete removes a remote config.
func (s *Store) Delete(name string) error {
	return s.write(func() error {
		if _, ok := s.items[name]; !ok {
			return ErrNotFound
		}
		delete(s.items, name)
		return s.save()
	})
}

// Manager serves pull-through requests across the configured remotes.
type Manager struct {
	store        *Store
	blobs        storage.Storage
	cacheRoot    string
	lfsThreshold int64
	client       *http.Client
	metaClient   *http.Client
	noRedirect   *http.Client

	mu     sync.Mutex
	caches map[string]*repo.Service
	// inflight dedupes metadata refreshes per repository.
	inflight map[string]*sync.Mutex
}

// New creates a Manager caching under cacheRoot/<remote>.
func New(store *Store, blobs storage.Storage, cacheRoot string, lfsThreshold int64) *Manager {
	m := &Manager{
		store:        store,
		blobs:        blobs,
		cacheRoot:    cacheRoot,
		lfsThreshold: lfsThreshold,
		client:       certs.Client(0),
		metaClient:   certs.Client(30 * time.Second),
		caches:       map[string]*repo.Service{},
		inflight:     map[string]*sync.Mutex{},
	}
	m.noRedirect = &http.Client{
		Timeout:       30 * time.Second,
		Transport:     certs.NewTransport(),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return m
}

// Store exposes the config store.
func (m *Manager) Store() *Store { return m.store }

// Cache returns the repo.Service backing a remote's cache.
func (m *Manager) Cache(name string) (*repo.Service, error) {
	cfg, err := m.store.Get(name)
	if err != nil {
		return nil, err
	}
	if !cfg.IsHuggingFace() {
		return nil, ErrNotFound
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if c, ok := m.caches[name]; ok {
		return c, nil
	}
	c, err := repo.New(filepath.Join(m.cacheRoot, name), m.blobs, m.lfsThreshold)
	if err != nil {
		return nil, err
	}
	m.caches[name] = c
	return c, nil
}

// Purge deletes everything cached for a remote.
func (m *Manager) Purge(name string) error {
	m.mu.Lock()
	delete(m.caches, name)
	m.mu.Unlock()
	return os.RemoveAll(filepath.Join(m.cacheRoot, name))
}

// Stats summarises a remote's cache.
type Stats struct {
	Repositories int   `json:"repositories"`
	Files        int   `json:"files"`
	Bytes        int64 `json:"bytes"`
}

// Stats returns cache usage for a remote.
func (m *Manager) Stats(name string) (Stats, error) {
	var st Stats
	if cfg, err := m.store.Get(name); err != nil || !cfg.IsHuggingFace() {
		return st, nil
	}
	if _, err := os.Stat(filepath.Join(m.cacheRoot, name)); os.IsNotExist(err) {
		return st, nil
	}
	c, err := m.Cache(name)
	if err != nil {
		return st, err
	}
	repos, err := c.List("")
	if err != nil {
		return st, err
	}
	st.Repositories = len(repos)
	for _, r := range repos {
		files, _ := c.Files(r.Type, r.Namespace, r.Name)
		for _, f := range files {
			st.Files++
			st.Bytes += f.Size
		}
	}
	return st, nil
}

// Hit is a repository resolved through a remote.
type Hit struct {
	Remote Config
	Cache  *repo.Service
	Meta   *repo.Meta
}

// Cached lists every cached repository across all remotes (no network).
func (m *Manager) Cached() []Hit {
	var out []Hit
	for _, cfg := range m.store.List() {
		if !cfg.IsHuggingFace() {
			continue
		}
		if _, err := os.Stat(filepath.Join(m.cacheRoot, cfg.Name)); err != nil {
			continue
		}
		c, err := m.Cache(cfg.Name)
		if err != nil {
			continue
		}
		repos, _ := c.List("")
		for _, r := range repos {
			out = append(out, Hit{Remote: cfg, Cache: c, Meta: r})
		}
	}
	return out
}

// FindCached returns the cached entry for t/ns/name on any remote, without
// contacting the upstream.
func (m *Manager) FindCached(t repo.Type, ns, name string) (*Hit, bool) {
	for _, cfg := range m.store.List() {
		if !cfg.IsHuggingFace() {
			continue
		}
		if _, err := os.Stat(filepath.Join(m.cacheRoot, cfg.Name)); err != nil {
			continue
		}
		c, err := m.Cache(cfg.Name)
		if err != nil {
			continue
		}
		if meta, err := c.Get(t, ns, name); err == nil {
			return &Hit{Remote: cfg, Cache: c, Meta: meta}, true
		}
	}
	return nil, false
}

// Lookup resolves t/ns/name through remoteName, or through every enabled
// remote in priority order when remoteName is empty. Metadata is refreshed
// when older than the remote's TTL; a stale cache is served if the
// upstream cannot be reached.
func (m *Manager) Lookup(ctx context.Context, remoteName string, t repo.Type, ns, name string) (*Hit, error) {
	var candidates []Config
	if remoteName != "" {
		cfg, err := m.store.Get(remoteName)
		if err != nil {
			return nil, err
		}
		if !cfg.IsHuggingFace() {
			return nil, ErrNotFound
		}
		candidates = []Config{cfg}
	} else {
		for _, cfg := range m.store.List() {
			if cfg.Enabled && cfg.IsHuggingFace() {
				candidates = append(candidates, cfg)
			}
		}
	}
	var lastErr error = ErrNoMatch
	for _, cfg := range candidates {
		hit, err := m.lookupOne(ctx, cfg, t, ns, name)
		if err == nil {
			return hit, nil
		}
		if !errors.Is(err, repo.ErrNotFound) {
			lastErr = err
		}
	}
	return nil, lastErr
}

func (m *Manager) lockRepo(key string) func() {
	m.mu.Lock()
	mu, ok := m.inflight[key]
	if !ok {
		mu = &sync.Mutex{}
		m.inflight[key] = mu
	}
	m.mu.Unlock()
	mu.Lock()
	return mu.Unlock
}

func (m *Manager) lookupOne(ctx context.Context, cfg Config, t repo.Type, ns, name string) (*Hit, error) {
	hit, _, err := m.lookup(ctx, cfg, t, ns, name, false)
	return hit, err
}

// RefreshResult describes a forced metadata refresh.
type RefreshResult struct {
	Hit *Hit
	// Changed is true when the upstream commit differs from the cached one;
	// the cached tree has then been reset.
	Changed bool
	// PreviouslyCached lists file paths that were cached before a reset.
	PreviouslyCached []string
}

// Refresh re-reads the upstream metadata regardless of the TTL.
func (m *Manager) Refresh(ctx context.Context, cfg Config, t repo.Type, ns, name string) (*RefreshResult, error) {
	hit, res, err := m.lookup(ctx, cfg, t, ns, name, true)
	if err != nil {
		return nil, err
	}
	res.Hit = hit
	return res, nil
}

func (m *Manager) lookup(ctx context.Context, cfg Config, t repo.Type, ns, name string, force bool) (*Hit, *RefreshResult, error) {
	res := &RefreshResult{}
	hit, err := m.lookupInner(ctx, cfg, t, ns, name, force, res)
	return hit, res, err
}

func (m *Manager) lookupInner(ctx context.Context, cfg Config, t repo.Type, ns, name string, force bool, res *RefreshResult) (*Hit, error) {
	if err := repo.ValidateName(ns); err != nil {
		return nil, repo.ErrNotFound
	}
	if err := repo.ValidateName(name); err != nil {
		return nil, repo.ErrNotFound
	}
	cache, err := m.Cache(cfg.Name)
	if err != nil {
		return nil, err
	}
	unlock := m.lockRepo(cfg.Name + "/" + string(t) + "/" + ns + "/" + name)
	defer unlock()

	meta, err := cache.Get(t, ns, name)
	fresh := err == nil && time.Since(meta.SyncedAt) < cfg.ttl() && !force
	if fresh || (cfg.Offline && err == nil) {
		return &Hit{Remote: cfg, Cache: cache, Meta: meta}, nil
	}
	if cfg.Offline {
		return nil, repo.ErrNotFound
	}

	up, uerr := m.fetchMeta(ctx, cfg, t, ns, name)
	if uerr != nil {
		if err == nil && !errors.Is(uerr, repo.ErrNotFound) {
			log.Printf("remote %s: serving stale metadata for %s/%s: %v", cfg.Name, ns, name, uerr)
			return &Hit{Remote: cfg, Cache: cache, Meta: meta}, nil
		}
		if errors.Is(uerr, repo.ErrNotFound) && err == nil {
			// Upstream dropped it; keep serving what we have.
			return &Hit{Remote: cfg, Cache: cache, Meta: meta}, nil
		}
		return nil, uerr
	}

	now := time.Now().UTC()
	if err != nil {
		meta = &repo.Meta{
			ID: ns + "/" + name, Type: t, Namespace: ns, Name: name,
			CreatedAt: now, Groups: []string{}, Source: cfg.Name,
		}
	} else if meta.UpstreamSha != "" && meta.UpstreamSha != up.sha {
		// New upstream commit: cached file contents may be stale.
		res.Changed = true
		if files, err := cache.Files(t, ns, name); err == nil {
			for _, f := range files {
				res.PreviouslyCached = append(res.PreviouslyCached, f.Path)
			}
		}
		if err := cache.ResetTree(t, ns, name); err != nil {
			return nil, err
		}
	}
	// Keep ETags learned from earlier downloads for unchanged files.
	prev := map[string]repo.UpstreamFile{}
	for _, f := range meta.UpstreamFiles {
		prev[f.Path] = f
	}
	meta.Source = cfg.Name
	meta.UpstreamSha = up.sha
	meta.Private = false
	meta.Description = up.description
	meta.SyncedAt = now
	meta.LastModified = up.lastModified
	if meta.LastModified.IsZero() {
		meta.LastModified = now
	}
	meta.Sha = up.sha
	meta.UpstreamFiles = up.files
	for i, f := range meta.UpstreamFiles {
		if p, ok := prev[f.Path]; ok && p.Size == f.Size && p.Sha256 == f.Sha256 && meta.UpstreamSha == up.sha {
			meta.UpstreamFiles[i].ETag = p.ETag
		}
	}
	if err := cache.SaveMeta(meta); err != nil {
		return nil, err
	}
	meta, err = cache.Get(t, ns, name)
	if err != nil {
		return nil, err
	}
	return &Hit{Remote: cfg, Cache: cache, Meta: meta}, nil
}

type upstreamMeta struct {
	sha          string
	description  string
	lastModified time.Time
	files        []repo.UpstreamFile
}

func (m *Manager) newRequest(ctx context.Context, cfg Config, method, rawURL string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ladon/1.0 (pull-through cache)")
	if cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
	}
	return req, nil
}

func (m *Manager) fetchMeta(ctx context.Context, cfg Config, t repo.Type, ns, name string) (*upstreamMeta, error) {
	req, err := m.newRequest(ctx, cfg, http.MethodGet, fmt.Sprintf("%s/api/%s/%s/%s?blobs=true", cfg.URL, t.Plural(), ns, name))
	if err != nil {
		return nil, err
	}
	resp, err := m.metaClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUpstream, err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return nil, repo.ErrNotFound
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("%w: %s returned %d", ErrUpstream, cfg.URL, resp.StatusCode)
	}
	var body struct {
		Sha          string `json:"sha"`
		Description  string `json:"description"`
		LastModified string `json:"lastModified"`
		Siblings     []struct {
			Rfilename string `json:"rfilename"`
			Size      int64  `json:"size"`
			LFS       *struct {
				Oid  string `json:"oid"`
				Size int64  `json:"size"`
			} `json:"lfs"`
		} `json:"siblings"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 50<<20)).Decode(&body); err != nil {
		return nil, fmt.Errorf("%w: bad metadata from %s: %v", ErrUpstream, cfg.URL, err)
	}
	if body.Sha == "" {
		return nil, fmt.Errorf("%w: metadata from %s has no sha", ErrUpstream, cfg.URL)
	}
	up := &upstreamMeta{sha: body.Sha, description: body.Description}
	if ts, err := time.Parse(time.RFC3339Nano, body.LastModified); err == nil {
		up.lastModified = ts
	}
	for _, s := range body.Siblings {
		f := repo.UpstreamFile{Path: s.Rfilename, Size: s.Size}
		if s.LFS != nil {
			f.Sha256 = s.LFS.Oid
			if f.Size == 0 {
				f.Size = s.LFS.Size
			}
		}
		up.files = append(up.files, f)
	}
	return up, nil
}

func resolvePrefix(t repo.Type) string {
	if t == repo.Model {
		return ""
	}
	return "/" + t.Plural()
}

func (m *Manager) fileURL(cfg Config, meta *repo.Meta, path string) string {
	parts := strings.Split(path, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return fmt.Sprintf("%s%s/%s/resolve/%s/%s", cfg.URL, resolvePrefix(meta.Type), meta.ID, meta.UpstreamSha, strings.Join(parts, "/"))
}

// Tree lists the upstream file list with cached flags.
func (m *Manager) Tree(hit *Hit) ([]repo.Entry, error) {
	local, err := hit.Cache.Files(hit.Meta.Type, hit.Meta.Namespace, hit.Meta.Name)
	if err != nil {
		return nil, err
	}
	present := map[string]repo.FileInfo{}
	for _, f := range local {
		present[f.Path] = f
	}
	entries := make([]repo.Entry, 0, len(hit.Meta.UpstreamFiles))
	for _, f := range hit.Meta.UpstreamFiles {
		_, cached := present[f.Path]
		c := cached
		e := repo.Entry{Type: "file", Path: f.Path, Size: f.Size, Oid: f.Sha256, Cached: &c}
		if f.Sha256 != "" {
			e.LFS = &repo.LFSInfo{Oid: f.Sha256, Sha256: f.Sha256, Size: f.Size, PointerSize: 134}
		}
		entries = append(entries, e)
	}
	return entries, nil
}

// FileHead describes a file for HEAD responses.
type FileHead struct {
	Size   int64
	ETag   string
	Cached bool
}

func (m *Manager) upstreamFile(hit *Hit, path string) (repo.UpstreamFile, bool) {
	for _, f := range hit.Meta.UpstreamFiles {
		if f.Path == path {
			return f, true
		}
	}
	return repo.UpstreamFile{}, false
}

// Head returns validators for a file, probing the upstream when needed.
func (m *Manager) Head(ctx context.Context, hit *Hit, path string) (*FileHead, error) {
	cleaned, err := repo.CleanPath(path)
	if err != nil {
		return nil, err
	}
	uf, ok := m.upstreamFile(hit, cleaned)
	if !ok {
		return nil, repo.ErrFileMissing
	}
	if _, info, err := hit.Cache.Stat(hit.Meta.Type, hit.Meta.Namespace, hit.Meta.Name, "", cleaned); err == nil {
		etag := uf.ETag
		if etag == "" {
			etag = `"` + info.Sha256 + `"`
		}
		return &FileHead{Size: info.Size, ETag: etag, Cached: true}, nil
	}
	if hit.Remote.Offline {
		return nil, repo.ErrFileMissing
	}
	if uf.ETag != "" && uf.Size > 0 {
		return &FileHead{Size: uf.Size, ETag: uf.ETag}, nil
	}
	req, err := m.newRequest(ctx, hit.Remote, http.MethodHead, m.fileURL(hit.Remote, hit.Meta, cleaned))
	if err != nil {
		return nil, err
	}
	resp, err := m.noRedirect.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUpstream, err)
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, repo.ErrFileMissing
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("%w: HEAD %s returned %d", ErrUpstream, cleaned, resp.StatusCode)
	}
	head := &FileHead{Size: uf.Size, ETag: pickETag(resp.Header)}
	if v := resp.Header.Get("X-Linked-Size"); v != "" {
		head.Size, _ = strconv.ParseInt(v, 10, 64)
	} else if resp.ContentLength > 0 {
		head.Size = resp.ContentLength
	}
	m.rememberETag(hit, cleaned, head.ETag)
	return head, nil
}

func pickETag(h http.Header) string {
	if v := h.Get("X-Linked-Etag"); v != "" {
		return v
	}
	return h.Get("ETag")
}

func (m *Manager) rememberETag(hit *Hit, path, etag string) {
	if etag == "" {
		return
	}
	for i, f := range hit.Meta.UpstreamFiles {
		if f.Path == path && f.ETag != etag {
			hit.Meta.UpstreamFiles[i].ETag = etag
			_ = hit.Cache.SaveMeta(hit.Meta)
			return
		}
	}
}

// Serve writes the file to w, from cache when present, otherwise streaming
// it from the upstream while storing a copy. Range requests on uncached
// files are proxied without caching.
func (m *Manager) Serve(ctx context.Context, w http.ResponseWriter, r *http.Request, hit *Hit, path string) error {
	cleaned, err := repo.CleanPath(path)
	if err != nil {
		return err
	}
	uf, ok := m.upstreamFile(hit, cleaned)
	if !ok {
		return repo.ErrFileMissing
	}
	meta := hit.Meta
	if f, _, info, err := hit.Cache.Open(ctx, meta.Type, meta.Namespace, meta.Name, "", cleaned); err == nil {
		defer f.Close()
		etag := uf.ETag
		if etag == "" {
			etag = `"` + info.Sha256 + `"`
		}
		setFileHeaders(w, etag, meta.UpstreamSha, info.Size, cleaned)
		w.Header().Set("X-Cache", "HIT")
		http.ServeContent(w, r, filepath.Base(cleaned), info.ModTime, f)
		return nil
	}

	if hit.Remote.Offline {
		return repo.ErrFileMissing
	}
	req, err := m.newRequest(ctx, hit.Remote, r.Method, m.fileURL(hit.Remote, meta, cleaned))
	if err != nil {
		return err
	}
	rng := r.Header.Get("Range")
	if rng != "" {
		req.Header.Set("Range", rng)
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUpstream, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return repo.ErrFileMissing
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("%w: GET %s returned %d", ErrUpstream, cleaned, resp.StatusCode)
	}
	etag := pickETag(resp.Header)
	if etag == "" {
		etag = uf.ETag
	}
	m.rememberETag(hit, cleaned, etag)
	size := resp.ContentLength
	if v := resp.Header.Get("X-Linked-Size"); v != "" && resp.StatusCode == http.StatusOK {
		size, _ = strconv.ParseInt(v, 10, 64)
	}
	setFileHeaders(w, etag, meta.UpstreamSha, size, cleaned)
	w.Header().Set("X-Cache", "MISS")
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return nil
	}
	if resp.StatusCode == http.StatusPartialContent || rng != "" {
		if cr := resp.Header.Get("Content-Range"); cr != "" {
			w.Header().Set("Content-Range", cr)
		}
		w.Header().Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
		w.WriteHeader(resp.StatusCode)
		_, err := io.Copy(w, resp.Body)
		return err
	}
	w.WriteHeader(http.StatusOK)
	oid, n, err := m.blobs.StoreReader(ctx, io.TeeReader(resp.Body, w))
	if err != nil {
		return nil // client went away or upstream broke mid-stream; nothing cached
	}
	if size > 0 && n != size {
		return nil
	}
	if _, _, err := hit.Cache.Apply(ctx, meta.Type, meta.Namespace, meta.Name, []repo.Op{{Kind: repo.OpPut, Path: cleaned, Oid: oid, Size: n}}); err != nil {
		log.Printf("remote %s: caching %s/%s/%s failed: %v", hit.Remote.Name, meta.ID, meta.UpstreamSha[:8], cleaned, err)
	}
	return nil
}

func setFileHeaders(w http.ResponseWriter, etag, commit string, size int64, path string) {
	if etag != "" {
		w.Header().Set("ETag", etag)
		w.Header().Set("X-Linked-Etag", etag)
	}
	w.Header().Set("X-Repo-Commit", commit)
	if size > 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		w.Header().Set("X-Linked-Size", strconv.FormatInt(size, 10))
	}
	w.Header().Set("Accept-Ranges", "bytes")
	if w.Header().Get("Content-Type") == "" {
		w.Header().Set("Content-Type", "application/octet-stream")
	}
	_ = path
}

// IsCachedFile reports whether path is present in the cache for hit.
func (m *Manager) IsCachedFile(ctx context.Context, hit *Hit, path string) bool {
	f, _, _, err := hit.Cache.Open(ctx, hit.Meta.Type, hit.Meta.Namespace, hit.Meta.Name, "", path)
	if err != nil {
		return false
	}
	f.Close()
	return true
}

// Prefetch downloads path into the cache without a client waiting for it.
// It returns the number of bytes fetched (0 when already cached).
func (m *Manager) Prefetch(ctx context.Context, hit *Hit, path string) (int64, error) {
	if m.IsCachedFile(ctx, hit, path) {
		return 0, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "/prefetch", nil)
	if err != nil {
		return 0, err
	}
	w := &discardWriter{hdr: http.Header{}}
	if err := m.Serve(ctx, w, req, hit, path); err != nil {
		return 0, err
	}
	if !m.IsCachedFile(ctx, hit, path) {
		return w.n, fmt.Errorf("%w: %s was not cached", ErrUpstream, path)
	}
	return w.n, nil
}

type discardWriter struct {
	hdr    http.Header
	status int
	n      int64
}

func (d *discardWriter) Header() http.Header  { return d.hdr }
func (d *discardWriter) WriteHeader(code int) { d.status = code }
func (d *discardWriter) Write(p []byte) (int, error) {
	d.n += int64(len(p))
	return len(p), nil
}
