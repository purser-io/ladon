package apt

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"ladon/internal/remote"
)

// Gate errors.
var (
	// ErrBlocked means policy refuses the package.
	ErrBlocked = errors.New("blocked by vulnerability policy")
	// ErrNeedContent asks the proxy to fetch the package and have its
	// content reviewed before it is served (repositories without
	// distribution advisories).
	ErrNeedContent = errors.New("package content must be reviewed")
)

// BlockedError explains a refusal. Pending is set when there is no
// verdict yet (scan running or unavailable) rather than a finding.
type BlockedError struct {
	Reason  string
	Pending bool
}

func (e *BlockedError) Error() string { return e.Reason }

// Is makes errors.Is(err, ErrBlocked) true.
func (e *BlockedError) Is(target error) bool { return target == ErrBlocked }

// IndexedPackage is one package of a Packages index. Rel is its path
// relative to the remote root.
type IndexedPackage struct {
	Rel           string
	Package       string
	Version       string
	Arch          string
	Source        string
	SourceVersion string
	Size          int64
}

// SuiteInfo identifies a suite (or flat directory) of a remote. Key is
// the directory of its Release file; Fields are the Release header
// fields (Origin, Label, Suite, Codename, Version, ...).
type SuiteInfo struct {
	Key    string
	Fields map[string]string
}

// Gate decides which package files may be fetched, kept and served.
type Gate interface {
	// Applies reports whether the remote's package files need a verdict.
	Applies(cfg remote.Config) bool
	// ReviewSuite assesses the packages of one suite before a mirror
	// downloads them. It returns the paths to leave out with the reason,
	// and whether the suite's packages need a content review instead
	// (no advisories exist for it). An error fails the sync.
	ReviewSuite(ctx context.Context, cfg remote.Config, suite SuiteInfo, pkgs []IndexedPackage) (blocked map[string]string, content bool, err error)
	// CheckFile decides on serving one package file: nil allows it, a
	// *BlockedError refuses it, ErrNeedContent asks for ReviewContent.
	CheckFile(ctx context.Context, cfg remote.Config, rel string) error
	// ReviewContent assesses a stored package file; nil allows it.
	ReviewContent(ctx context.Context, cfg remote.Config, rel, hash string, size int64) error
	// IndexServed is told when a client fetched a Release or Packages
	// file, so the gate can review indexes ahead of package requests.
	IndexServed(cfg remote.Config, rel string)
}

// isIndexFile reports whether rel is a Release file or a Packages index
// (by name or by digest).
func isIndexFile(rel string) bool {
	base := path.Base(rel)
	return base == "InRelease" || base == "Release" || strings.HasPrefix(base, "Packages") || strings.Contains(rel, "/by-hash/")
}

// SetGate installs the vulnerability gate.
func (p *Proxy) SetGate(g Gate) { p.gate = g }

func (p *Proxy) gated(cfg remote.Config) bool {
	return p.gate != nil && p.gate.Applies(cfg)
}

// ReleaseFields returns the header fields of a Release file (the body of
// an InRelease works too).
func ReleaseFields(data []byte) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(clearsignedBody(data)))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || line[0] == ' ' || line[0] == '\t' {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if v = strings.TrimSpace(v); v != "" {
			out[k] = v
		}
	}
	return out
}

// IndexRef names a Packages index listed in a Release file.
type IndexRef struct {
	Path   string // relative to the Release directory
	SHA256 string
	Size   int64
}

// ReleaseIndexes lists the Packages indexes of a Release file, one per
// directory, preferring xz over gz over plain.
func ReleaseIndexes(data []byte) []IndexRef {
	listed, _, err := parseRelease(clearsignedBody(data))
	if err != nil {
		return nil
	}
	rank := func(name string) int {
		switch {
		case strings.HasSuffix(name, ".xz"):
			return 3
		case strings.HasSuffix(name, ".gz"):
			return 2
		case name == "Packages":
			return 1
		}
		return 0
	}
	best := map[string]releaseEntry{}
	for name, e := range listed {
		base := path.Base(name)
		if rank(base) == 0 || e.Hash == "" {
			continue
		}
		dir := path.Dir(name)
		if cur, ok := best[dir]; !ok || rank(base) > rank(path.Base(cur.Path)) {
			best[dir] = e
		}
	}
	out := make([]IndexRef, 0, len(best))
	for _, e := range best {
		out = append(out, IndexRef{Path: e.Path, SHA256: e.Hash, Size: e.Size})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// ParseIndex reads a Packages index (plain, .gz or .xz by name) and
// returns its packages with paths resolved against poolBase.
func ParseIndex(name string, data []byte, poolBase string) ([]IndexedPackage, error) {
	r, err := decompressIndex(path.Base(name), data)
	if err != nil {
		return nil, err
	}
	var out []IndexedPackage
	err = parsePackages(r, func(e pkgEntry) {
		if ip, ok := indexed(e, poolBase); ok {
			out = append(out, ip)
		}
	})
	return out, err
}

func indexed(e pkgEntry, poolBase string) (IndexedPackage, bool) {
	rel := strings.TrimPrefix(path.Clean(path.Join(poolBase, e.Filename)), "/")
	if strings.Contains(rel, "..") || e.Package == "" || e.Version == "" {
		return IndexedPackage{}, false
	}
	return IndexedPackage{Rel: rel, Package: e.Package, Version: e.Version, Arch: e.Architecture, Source: e.Source, SourceVersion: e.SourceVersion, Size: e.Size}, true
}

// PoolBase returns the directory package Filenames of an index are
// relative to: the remote root for dists/ suites, the Release directory
// for flat repositories.
func PoolBase(releaseDir string) string {
	if strings.HasPrefix(releaseDir, "dists/") {
		return ""
	}
	return strings.TrimSuffix(releaseDir, "/")
}

// CachedMeta returns the cache record of rel when its content is held.
func (p *Proxy) CachedMeta(ctx context.Context, cfg remote.Config, rel string) (CacheMeta, bool) {
	m, ok := p.readMeta(cfg, rel)
	if !ok || m.Hash == "" {
		return CacheMeta{}, false
	}
	if exists, _ := p.blobs.Exists(ctx, m.Hash); !exists {
		return CacheMeta{}, false
	}
	return m, true
}

// FetchToCache downloads rel from the upstream (verifying want when
// given) and records it in the remote's cache.
func (p *Proxy) FetchToCache(ctx context.Context, cfg remote.Config, rel, want string) (CacheMeta, error) {
	if cfg.Offline {
		return CacheMeta{}, ErrPkgNotFound
	}
	hash, n, ct, err := p.fetchBlob(ctx, cfg, rel, want)
	if err != nil {
		return CacheMeta{}, err
	}
	if n < 0 {
		if f, err := p.blobs.Open(ctx, hash); err == nil {
			n, _ = f.Seek(0, io.SeekEnd)
			f.Close()
		}
	}
	if ct == "" {
		ct = contentTypeFor(rel)
	}
	m := CacheMeta{Hash: hash, Size: n, ContentType: ct, FetchedAt: time.Now().UTC()}
	p.writeMetaFor(cfg, rel, m)
	return m, nil
}

// ReadBlob returns a stored blob's content.
func (p *Proxy) ReadBlob(ctx context.Context, hash string) ([]byte, error) {
	return p.readBlob(ctx, hash)
}

// OpenBlob opens a stored blob.
func (p *Proxy) OpenBlob(ctx context.Context, hash string) (io.ReadSeekCloser, error) {
	return p.blobs.Open(ctx, hash)
}

// HasBlob reports whether the blob store holds hash.
func (p *Proxy) HasBlob(ctx context.Context, hash string) bool {
	ok, _ := p.blobs.Exists(ctx, hash)
	return ok
}

// DropFile forgets a cached file; its blob is reclaimed by garbage
// collection once nothing else refers to it.
func (p *Proxy) DropFile(cfg remote.Config, rel string) bool {
	return os.Remove(p.metaPath(cfg, rel)) == nil
}

// ReadRelease returns the cached Release content of a suite directory
// (InRelease body or Release), or nil.
func (p *Proxy) ReadRelease(ctx context.Context, cfg remote.Config, releaseDir string) []byte {
	for _, name := range []string{"InRelease", "Release"} {
		if m, ok := p.CachedMeta(ctx, cfg, releaseDir+name); ok {
			if data, err := p.readBlob(ctx, m.Hash); err == nil {
				return clearsignedBody(data)
			}
		}
	}
	return nil
}

// CachedReleaseDirs lists the directories of this remote that hold a
// cached Release or InRelease file: "dists/<suite>/" for standard suites,
// the directory itself for flat repositories. Package trees are skipped.
func (p *Proxy) CachedReleaseDirs(name string) []string {
	root := filepath.Join(p.cacheRoot, name, "apt")
	seen := map[string]bool{}
	_ = filepath.WalkDir(root, func(pth string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if n := d.Name(); n == "pool" || n == "by-hash" {
				return filepath.SkipDir
			}
			return nil
		}
		if n := d.Name(); n == "InRelease.meta.json" || n == "Release.meta.json" {
			rel, _ := filepath.Rel(root, filepath.Dir(pth))
			dir := filepath.ToSlash(rel)
			if dir == "." {
				dir = ""
			} else {
				dir += "/"
			}
			seen[dir] = true
		}
		return nil
	})
	out := make([]string, 0, len(seen))
	for d := range seen {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

// MirrorInventory replays the mirror's held snapshot: for every suite it
// calls fn with the suite and the packages its cached indexes list. It
// does not contact the upstream.
func (p *Proxy) MirrorInventory(ctx context.Context, cfg remote.Config, fn func(SuiteInfo, []IndexedPackage) error) error {
	m := cfg.Mirror
	if m == nil {
		return errors.New("remote is not configured as a mirror")
	}
	for _, suite := range m.Suites {
		releaseDir, poolBase := suiteBase(m, suite)
		rel := p.ReadRelease(ctx, cfg, releaseDir)
		if rel == nil {
			continue // never synced
		}
		listed, relComponents, err := parseRelease(rel)
		if err != nil {
			continue
		}
		var pkgs []IndexedPackage
		parsed := map[string]bool{}
		for _, idx := range selectIndexes(m, listed, relComponents) {
			base := path.Base(idx.Path)
			if !strings.HasPrefix(base, "Packages") || parsed[path.Dir(idx.Path)] {
				continue
			}
			meta, ok := p.CachedMeta(ctx, cfg, releaseDir+idx.Path)
			if !ok {
				continue
			}
			data, err := p.readBlob(ctx, meta.Hash)
			if err != nil {
				return err
			}
			list, err := ParseIndex(base, data, poolBase)
			if err != nil {
				return err
			}
			pkgs = append(pkgs, list...)
			parsed[path.Dir(idx.Path)] = true
		}
		if err := fn(SuiteInfo{Key: releaseDir, Fields: ReleaseFields(rel)}, pkgs); err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return nil
}

// MirrorSuiteDir returns the Release directory of a mirrored suite
// relative to the remote root ("dists/noble/", "ubuntu2404/x86_64/").
func MirrorSuiteDir(m *remote.APTMirror, suite string) string {
	dir, _ := suiteBase(m, suite)
	return dir
}

// IsPackageFile reports whether rel names a package file.
func IsPackageFile(rel string) bool { return isPackageFile(rel) }
