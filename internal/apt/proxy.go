package apt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"ladon/internal/certs"
	"ladon/internal/remote"
	"ladon/internal/storage"
)

// Proxy serves pull-through caches of upstream APT archives.
//
// Files under pool/ and */by-hash/* are immutable and cached forever. Index
// files under dists/ are revalidated against the upstream after the
// remote's metadata TTL (conditional requests), and served stale when the
// upstream cannot be reached.
type Proxy struct {
	store     *remote.Store
	cacheRoot string
	blobs     storage.Storage
	client    *http.Client
	freeSpace func() int64
	gate      Gate
}

var (
	jsonMarshal   = json.Marshal
	jsonUnmarshal = json.Unmarshal
)

// NewProxy creates a Proxy. Cache metadata lives under cacheRoot/<remote>/apt;
// file contents go to the blob store.
func NewProxy(store *remote.Store, cacheRoot string, blobs storage.Storage) *Proxy {
	return &Proxy{store: store, cacheRoot: cacheRoot, blobs: blobs, client: certs.Client(0)}
}

// CacheMeta describes one cached upstream file.
type CacheMeta struct {
	Hash         string    `json:"hash"`
	FetchedAt    time.Time `json:"fetchedAt"`
	ETag         string    `json:"etag,omitempty"`
	LastModified string    `json:"lastModified,omitempty"`
	ContentType  string    `json:"contentType,omitempty"`
	Size         int64     `json:"size"`
}

// ErrUpstream wraps upstream failures.
var ErrUpstream = remote.ErrUpstream

func (p *Proxy) metaPath(cfg remote.Config, rel string) string {
	return filepath.Join(p.cacheRoot, cfg.Name, "apt", filepath.FromSlash(rel)+".meta.json")
}

func immutable(rel string) bool {
	return strings.HasPrefix(rel, "pool/") || strings.Contains(rel, "/by-hash/") || isPackageFile(rel)
}

// Stats summarises a remote's APT cache.
func (p *Proxy) Stats(name string) (files int, bytes int64) {
	root := filepath.Join(p.cacheRoot, name, "apt")
	filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() && strings.HasSuffix(info.Name(), ".meta.json") {
			var m CacheMeta
			if data, err := os.ReadFile(path); err == nil && json.Unmarshal(data, &m) == nil {
				files++
				bytes += m.Size
			}
		}
		return nil
	})
	return
}

// Serve answers GET/HEAD for rel through the remote.
func (p *Proxy) Serve(ctx context.Context, w http.ResponseWriter, r *http.Request, cfg remote.Config, rel string) error {
	cleaned, err := CleanPath(rel)
	if err != nil {
		return err
	}
	// Package files pass the vulnerability gate before anything is read
	// from the cache or fetched from the upstream.
	needContent := false
	if isIndexFile(cleaned) && r.Method == http.MethodGet && p.gated(cfg) {
		defer p.gate.IndexServed(cfg, cleaned)
	}
	if isPackageFile(cleaned) && p.gated(cfg) {
		switch err := p.gate.CheckFile(ctx, cfg, cleaned); {
		case errors.Is(err, ErrNeedContent):
			needContent = true
		case err != nil:
			return err
		}
	}
	// Index files addressed by digest can be served straight from the blob
	// store whenever that content is present (mirrors always have it).
	if h, ok := byHash(cleaned); ok {
		if exists, _ := p.blobs.Exists(ctx, h); exists {
			return p.serveCached(ctx, w, r, CacheMeta{Hash: h}, "HIT")
		}
	}
	metaPath := p.metaPath(cfg, cleaned)
	var meta CacheMeta
	cached := false
	if data, err := os.ReadFile(metaPath); err == nil && json.Unmarshal(data, &meta) == nil && meta.Hash != "" {
		if ok, _ := p.blobs.Exists(ctx, meta.Hash); ok {
			cached = true
		}
	}
	ttl := 5 * time.Minute
	if cfg.MetadataTTL > 0 {
		ttl = time.Duration(cfg.MetadataTTL) * time.Second
	}
	// Mirrors serve their synced snapshot: indexes change only on sync, so the
	// packages they reference are always present.
	if cached && needContent {
		if err := p.gate.ReviewContent(ctx, cfg, cleaned, meta.Hash, meta.Size); err != nil {
			if errors.Is(err, ErrBlocked) {
				var be *BlockedError
				if errors.As(err, &be) && !be.Pending {
					os.Remove(metaPath) // never keep what policy refuses
				}
			}
			return err
		}
	}
	if cached && (cfg.Offline || cfg.Mirror != nil || immutable(cleaned) || time.Since(meta.FetchedAt) < ttl) {
		return p.serveCached(ctx, w, r, meta, "HIT")
	}
	if cfg.Offline {
		return ErrPkgNotFound
	}
	if needContent && r.Method != http.MethodHead {
		// Fetch completely, review, and only then serve and keep it.
		hash, n, ct, err := p.fetchBlob(ctx, cfg, cleaned, "")
		if err != nil {
			return err
		}
		if n < 0 {
			n = 0
		}
		if err := p.gate.ReviewContent(ctx, cfg, cleaned, hash, n); err != nil {
			return err
		}
		if ct == "" {
			ct = contentTypeFor(cleaned)
		}
		meta = CacheMeta{Hash: hash, Size: n, ContentType: ct, FetchedAt: time.Now().UTC()}
		p.writeMetaFor(cfg, cleaned, meta)
		return p.serveCached(ctx, w, r, meta, "MISS")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.URL+"/"+cleaned, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "ladon/1.0 (apt cache)")
	if cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
	}
	if cached {
		if meta.ETag != "" {
			req.Header.Set("If-None-Match", meta.ETag)
		}
		if meta.LastModified != "" {
			req.Header.Set("If-Modified-Since", meta.LastModified)
		}
	}
	resp, err := p.client.Do(req)
	if err != nil {
		if cached {
			log.Printf("apt remote %s: serving stale %s: %v", cfg.Name, cleaned, err)
			return p.serveCached(ctx, w, r, meta, "STALE")
		}
		return fmt.Errorf("%w: %v", ErrUpstream, err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotModified && cached:
		meta.FetchedAt = time.Now().UTC()
		writeMeta(metaPath, meta)
		return p.serveCached(ctx, w, r, meta, "REVALIDATED")
	case resp.StatusCode == http.StatusNotFound:
		if cached {
			os.Remove(metaPath)
		}
		return ErrPkgNotFound
	case resp.StatusCode >= 400:
		if cached {
			return p.serveCached(ctx, w, r, meta, "STALE")
		}
		return fmt.Errorf("%w: %s returned %d for %s", ErrUpstream, cfg.URL, resp.StatusCode, cleaned)
	}

	meta = CacheMeta{FetchedAt: time.Now().UTC(), ETag: resp.Header.Get("ETag"), LastModified: resp.Header.Get("Last-Modified"), ContentType: resp.Header.Get("Content-Type"), Size: resp.ContentLength}
	if meta.ContentType != "" {
		w.Header().Set("Content-Type", meta.ContentType)
	}
	if resp.ContentLength > 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
	}
	if meta.LastModified != "" {
		w.Header().Set("Last-Modified", meta.LastModified)
	}
	w.Header().Set("X-Cache", "MISS")
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return nil
	}
	w.WriteHeader(http.StatusOK)
	hash, n, err := p.blobs.StoreReader(ctx, io.TeeReader(resp.Body, w))
	if err != nil || (resp.ContentLength > 0 && n != resp.ContentLength) {
		return nil // client went away or upstream broke mid-stream; nothing cached
	}
	meta.Hash = hash
	meta.Size = n
	if err := os.MkdirAll(filepath.Dir(metaPath), 0o755); err == nil {
		writeMeta(metaPath, meta)
	}
	return nil
}

func writeMeta(path string, m CacheMeta) {
	data, _ := json.Marshal(m)
	os.WriteFile(path, data, 0o644)
}

func (p *Proxy) serveCached(ctx context.Context, w http.ResponseWriter, r *http.Request, meta CacheMeta, state string) error {
	f, err := p.blobs.Open(ctx, meta.Hash)
	if err != nil {
		return err
	}
	defer f.Close()
	if meta.ContentType != "" {
		w.Header().Set("Content-Type", meta.ContentType)
	} else {
		w.Header().Set("Content-Type", "application/octet-stream")
	}
	w.Header().Set("X-Cache", state)
	http.ServeContent(w, r, "", meta.FetchedAt, f)
	return nil
}

// CachedFile pairs a cache path with its metadata (for export).
type CachedFile struct {
	Path string    `json:"path"`
	Meta CacheMeta `json:"meta"`
}

// ExportCache lists every cached file of a remote (complete entries only).
func (p *Proxy) ExportCache(name string) ([]CachedFile, error) {
	all, err := p.listCache(name)
	if err != nil {
		return nil, err
	}
	out := all[:0]
	for _, f := range all {
		if f.Meta.Hash != "" {
			out = append(out, f)
		}
	}
	return out, nil
}

// IndexPaths lists the cached index files of a remote (everything except
// immutable pool files), including entries whose blob is incomplete and
// must be fetched again.
func (p *Proxy) IndexPaths(name string) ([]string, error) {
	all, err := p.listCache(name)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, f := range all {
		if !immutable(f.Path) {
			out = append(out, f.Path)
		}
	}
	return out, nil
}

func (p *Proxy) listCache(name string) ([]CachedFile, error) {
	root := filepath.Join(p.cacheRoot, name, "apt")
	var out []CachedFile
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(path, ".meta.json") {
			return nil
		}
		var m CacheMeta
		data, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(data, &m) != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, strings.TrimSuffix(path, ".meta.json"))
		out = append(out, CachedFile{Path: filepath.ToSlash(rel), Meta: m})
		return nil
	})
	if os.IsNotExist(err) {
		return nil, nil
	}
	return out, err
}

// ImportCache writes cache metadata for a remote (blobs must exist).
func (p *Proxy) ImportCache(name string, files []CachedFile) error {
	for _, f := range files {
		cleaned, err := CleanPath(f.Path)
		if err != nil {
			return err
		}
		mp := filepath.Join(p.cacheRoot, name, "apt", filepath.FromSlash(cleaned)+".meta.json")
		if err := os.MkdirAll(filepath.Dir(mp), 0o755); err != nil {
			return err
		}
		writeMeta(mp, f.Meta)
	}
	return nil
}

// isReleaseFile reports whether rel is a suite's signed entry point.
func isReleaseFile(rel string) bool {
	switch path.Base(rel) {
	case "Release", "InRelease", "Release.gpg":
		return true
	}
	return false
}

// ReplaceCache installs a complete mirror snapshot for a remote: package
// files and indexes first, the Release files that point at them last, then
// package files absent from the snapshot are dropped. Clients therefore
// never see a Release whose indexes or packages are missing.
func (p *Proxy) ReplaceCache(name string, files []CachedFile) (pruned int, err error) {
	var release []CachedFile
	keep := make(map[string]bool, len(files))
	for _, f := range files {
		cleaned, err := CleanPath(f.Path)
		if err != nil {
			return 0, err
		}
		keep[cleaned] = true
		if isReleaseFile(cleaned) {
			release = append(release, f)
			continue
		}
		if err := p.ImportCache(name, []CachedFile{f}); err != nil {
			return 0, err
		}
	}
	if err := p.ImportCache(name, release); err != nil {
		return 0, err
	}
	all, err := p.listCache(name)
	if err != nil {
		return 0, err
	}
	for _, f := range all {
		if !isPackageFile(f.Path) || keep[f.Path] {
			continue
		}
		mp := filepath.Join(p.cacheRoot, name, "apt", filepath.FromSlash(f.Path)+".meta.json")
		if os.Remove(mp) == nil {
			pruned++
		}
	}
	return pruned, nil
}

// Purge removes a remote's APT cache.
func (p *Proxy) Purge(name string) error {
	return os.RemoveAll(filepath.Join(p.cacheRoot, name, "apt"))
}

// IsNotFound reports whether err means the upstream has no such file.
func IsNotFound(err error) bool { return errors.Is(err, ErrPkgNotFound) }

// Refresh revalidates one cached index file regardless of the TTL and
// reports "updated", "unchanged" or "removed".
func (p *Proxy) Refresh(ctx context.Context, cfg remote.Config, rel string) (string, error) {
	cleaned, err := CleanPath(rel)
	if err != nil {
		return "", err
	}
	metaPath := p.metaPath(cfg, cleaned)
	var meta CacheMeta
	data, err := os.ReadFile(metaPath)
	if err != nil || json.Unmarshal(data, &meta) != nil {
		return "", ErrPkgNotFound
	}
	complete := meta.Hash != ""
	if complete {
		if ok, _ := p.blobs.Exists(ctx, meta.Hash); !ok {
			complete = false
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.URL+"/"+cleaned, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "ladon/1.0 (apt cache sync)")
	if cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
	}
	// Only revalidate conditionally when we actually hold the content.
	if complete && meta.ETag != "" {
		req.Header.Set("If-None-Match", meta.ETag)
	}
	if complete && meta.LastModified != "" {
		req.Header.Set("If-Modified-Since", meta.LastModified)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrUpstream, err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotModified:
		meta.FetchedAt = time.Now().UTC()
		writeMeta(metaPath, meta)
		return "unchanged", nil
	case resp.StatusCode == http.StatusNotFound:
		os.Remove(metaPath)
		return "removed", nil
	case resp.StatusCode >= 400:
		return "", fmt.Errorf("%w: %s returned %d for %s", ErrUpstream, cfg.URL, resp.StatusCode, cleaned)
	}
	hash, n, err := p.blobs.StoreReader(ctx, resp.Body)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrUpstream, err)
	}
	if resp.ContentLength > 0 && n != resp.ContentLength {
		return "", fmt.Errorf("%w: short read for %s", ErrUpstream, cleaned)
	}
	same := complete && hash == meta.Hash
	meta = CacheMeta{Hash: hash, FetchedAt: time.Now().UTC(), ETag: resp.Header.Get("ETag"), LastModified: resp.Header.Get("Last-Modified"), ContentType: resp.Header.Get("Content-Type"), Size: n}
	writeMeta(metaPath, meta)
	if same {
		return "unchanged", nil
	}
	return "updated", nil
}

// Immutable reports whether a cached path never changes upstream (pool files).
func Immutable(rel string) bool { return immutable(rel) }
