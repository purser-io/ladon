// Package repo implements the repository model used by the HuggingFace
// compatible API: namespaced repositories of type model, dataset or space,
// each holding a single "main" branch of files backed by content-addressable
// blob storage.
//
// On-disk layout under the service root:
//
//	<type>/<namespace>/<name>/config.json   repository metadata
//	<type>/<namespace>/<name>/index.json    path -> {sha256, size} index
//	<type>/<namespace>/<name>/main/...      working tree of the main branch
package repo

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"ladon/internal/lockfile"
	"ladon/internal/storage"
)

// Type is a repository kind.
type Type string

// Supported repository types.
const (
	Model   Type = "model"
	Dataset Type = "dataset"
	Space   Type = "space"
)

// AllTypes lists every supported repository type.
var AllTypes = []Type{Model, Dataset, Space}

// DefaultBranch is the only branch a repository has.
const DefaultBranch = "main"

// Errors returned by the service.
var (
	ErrNotFound    = errors.New("repository not found")
	ErrExists      = errors.New("repository already exists")
	ErrInvalidName = errors.New("invalid repository name")
	ErrInvalidPath = errors.New("invalid file path")
	ErrInvalidType = errors.New("invalid repository type")
	ErrRevision    = errors.New("revision not found")
	ErrFileMissing = errors.New("file not found")
)

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$`)

// ParseType accepts singular and plural forms ("model", "models", ...).
func ParseType(s string) (Type, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "model", "models":
		return Model, nil
	case "dataset", "datasets":
		return Dataset, nil
	case "space", "spaces":
		return Space, nil
	}
	return "", ErrInvalidType
}

// Plural returns the URL segment used by the HuggingFace API ("models").
func (t Type) Plural() string { return string(t) + "s" }

// Meta is persisted repository metadata.
type Meta struct {
	ID           string    `json:"id"`
	Type         Type      `json:"type"`
	Namespace    string    `json:"namespace"`
	Name         string    `json:"name"`
	Private      bool      `json:"private"`
	Description  string    `json:"description,omitempty"`
	CreatedAt    time.Time `json:"createdAt"`
	LastModified time.Time `json:"lastModified"`
	// Sha is a 40 hex char digest of the current tree, used as the commit id.
	Sha string `json:"sha"`
	// Groups, when non-empty, restricts access to members of these groups
	// (administrators always have access).
	Groups []string `json:"groups"`

	// Dependencies lists external artifacts the repository needs at runtime
	// (other Hub repositories, URL-fetched files, Python packages). They are
	// resolved and cached by the dependencies service.
	Dependencies []Dependency `json:"dependencies,omitempty"`

	// Fields below are set only on repositories cached from a remote.
	Source        string         `json:"source,omitempty"`      // remote name
	UpstreamSha   string         `json:"upstreamSha,omitempty"` // commit id reported by the upstream
	SyncedAt      time.Time      `json:"syncedAt,omitempty"`    // when metadata was last refreshed
	UpstreamFiles []UpstreamFile `json:"upstreamFiles,omitempty"`
}

// Dependency is one external artifact a repository depends on.
type Dependency struct {
	// Kind is "hub" (another Hub repository), "url" (a file fetched from a
	// URL and served under /files) or "pip" (a Python package).
	Kind string `json:"kind"`
	// hub: repository id (namespace/name), type and the remote to fetch through.
	Repo     string `json:"repo,omitempty"`
	RepoType string `json:"repoType,omitempty"`
	Remote   string `json:"remote,omitempty"`
	// url: source URL, destination collection and path.
	URL        string `json:"url,omitempty"`
	Collection string `json:"collection,omitempty"`
	Path       string `json:"path,omitempty"`
	// pip: project name, exact version (empty = latest) and the pypi remote.
	Package string `json:"package,omitempty"`
	Version string `json:"version,omitempty"`
	Index   string `json:"index,omitempty"`
	// Note is free text shown in the UI (why it is needed).
	Note string `json:"note,omitempty"`
}

// Key identifies a dependency within a repository.
func (d Dependency) Key() string {
	switch d.Kind {
	case "hub":
		return "hub:" + d.RepoType + ":" + d.Repo
	case "url":
		return "url:" + d.Collection + "/" + d.Path
	case "pip":
		return "pip:" + d.Index + ":" + d.Package + "==" + d.Version
	}
	return d.Kind
}

// UpstreamFile is one entry of an upstream repository's file list.
type UpstreamFile struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
	// Sha256 is the LFS object id when the upstream serves the file via LFS.
	Sha256 string `json:"sha256,omitempty"`
	// ETag is the value the upstream returned for the file, kept so cached
	// and proxied responses present the same validator to clients.
	ETag string `json:"etag,omitempty"`
}

// IsCached reports whether the repository mirrors a remote.
func (m *Meta) IsCached() bool { return m.Source != "" }

// FileInfo describes one file in a repository tree.
type FileInfo struct {
	Path    string    `json:"path"`
	Size    int64     `json:"size"`
	Sha256  string    `json:"sha256"`
	ModTime time.Time `json:"modTime"`
}

// Entry is one tree listing row in HuggingFace API shape.
type Entry struct {
	Type string   `json:"type"` // "file" or "directory"
	Path string   `json:"path"`
	Oid  string   `json:"oid"`
	Size int64    `json:"size"`
	LFS  *LFSInfo `json:"lfs,omitempty"`
	// Cached is set for remote repositories: whether the file is on disk.
	Cached *bool `json:"cached,omitempty"`
}

// LFSInfo is attached to entries for large files.
type LFSInfo struct {
	Oid         string `json:"oid"`
	Sha256      string `json:"sha256"`
	Size        int64  `json:"size"`
	PointerSize int    `json:"pointerSize"`
}

// Stats summarises repository counts and sizes.
type Stats struct {
	Repositories map[Type]int   `json:"repositories"`
	Bytes        map[Type]int64 `json:"bytes"`
	Files        int            `json:"files"`
	Private      int            `json:"private"`
	Public       int            `json:"public"`
}

type indexEntry struct {
	Sha256  string    `json:"sha256"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"modTime"`
}

type index struct {
	Files map[string]indexEntry `json:"files"`
}

// Service manages repositories under a root directory.
type Service struct {
	root         string
	blobs        storage.Storage
	lfsThreshold int64

	mu    sync.Mutex
	locks map[string]*sync.Mutex
}

// New creates a Service rooted at root using blobs for content storage.
func New(root string, blobs storage.Storage, lfsThreshold int64) (*Service, error) {
	for _, t := range AllTypes {
		if err := os.MkdirAll(filepath.Join(root, string(t)), 0o755); err != nil {
			return nil, fmt.Errorf("create %s dir: %w", t, err)
		}
	}
	return &Service{root: root, blobs: blobs, lfsThreshold: lfsThreshold, locks: map[string]*sync.Mutex{}}, nil
}

// Root returns the service root directory.
func (s *Service) Root() string { return s.root }

// Blobs returns the underlying blob store.
func (s *Service) Blobs() storage.Storage { return s.blobs }

// LFSThreshold returns the size above which files are treated as LFS.
func (s *Service) LFSThreshold() int64 { return s.lfsThreshold }

// lock serialises writers to one repository across goroutines and across
// processes sharing the same root (an advisory lock file under .locks/).
func (s *Service) lock(dir string) func() {
	s.mu.Lock()
	m, ok := s.locks[dir]
	if !ok {
		m = &sync.Mutex{}
		s.locks[dir] = m
	}
	s.mu.Unlock()
	m.Lock()
	rel, _ := filepath.Rel(s.root, dir)
	unlockFile, err := lockfile.Lock(filepath.Join(s.root, ".locks", strings.ReplaceAll(filepath.ToSlash(rel), "/", "__")+".lock"))
	if err != nil {
		// Fall back to the in-process lock; a read-only or exotic filesystem
		// should not take the server down.
		return m.Unlock
	}
	return func() {
		unlockFile()
		m.Unlock()
	}
}

// ValidateName checks a namespace or repository name.
func ValidateName(n string) error {
	if !nameRe.MatchString(n) || n == "." || n == ".." {
		return ErrInvalidName
	}
	return nil
}

// CleanPath normalises a repository-relative file path and rejects traversal.
func CleanPath(p string) (string, error) {
	p = strings.TrimSpace(strings.ReplaceAll(p, "\\", "/"))
	if p == "" {
		return "", ErrInvalidPath
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return "", ErrInvalidPath
		}
	}
	cleaned := path.Clean("/" + p)
	if cleaned == "/" {
		return "", ErrInvalidPath
	}
	cleaned = cleaned[1:]
	for _, seg := range strings.Split(cleaned, "/") {
		if seg == ".." || seg == "" {
			return "", ErrInvalidPath
		}
	}
	return cleaned, nil
}

func (s *Service) repoDir(t Type, ns, name string) (string, error) {
	if err := ValidateName(ns); err != nil {
		return "", err
	}
	if err := ValidateName(name); err != nil {
		return "", err
	}
	return filepath.Join(s.root, string(t), ns, name), nil
}

func treeDir(repoDir string) string { return filepath.Join(repoDir, DefaultBranch) }

func readMeta(repoDir string) (*Meta, error) {
	data, err := os.ReadFile(filepath.Join(repoDir, "config.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	var m Meta
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("parse config.json: %w", err)
	}
	return &m, nil
}

func writeMeta(repoDir string, m *Meta) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(repoDir, "config.json"), data)
}

func readIndex(repoDir string) (*index, error) {
	idx := &index{Files: map[string]indexEntry{}}
	data, err := os.ReadFile(filepath.Join(repoDir, "index.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return idx, nil
		}
		return nil, err
	}
	if err := json.Unmarshal(data, idx); err != nil {
		return nil, fmt.Errorf("parse index.json: %w", err)
	}
	if idx.Files == nil {
		idx.Files = map[string]indexEntry{}
	}
	return idx, nil
}

func writeIndex(repoDir string, idx *index) error {
	data, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(repoDir, "index.json"), data)
}

func atomicWrite(dest string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Chmod(name, 0o644); err != nil {
		os.Remove(name)
		return err
	}
	return os.Rename(name, dest)
}

// Create makes a new empty repository.
func (s *Service) Create(t Type, ns, name string, private bool) (*Meta, error) {
	dir, err := s.repoDir(t, ns, name)
	if err != nil {
		return nil, err
	}
	unlock := s.lock(dir)
	defer unlock()

	if _, err := readMeta(dir); err == nil {
		return nil, ErrExists
	}
	if err := os.MkdirAll(treeDir(dir), 0o755); err != nil {
		return nil, fmt.Errorf("create repository: %w", err)
	}
	now := time.Now().UTC()
	m := &Meta{
		ID:           ns + "/" + name,
		Type:         t,
		Namespace:    ns,
		Name:         name,
		Private:      private,
		CreatedAt:    now,
		LastModified: now,
		Sha:          treeSha(&index{Files: map[string]indexEntry{}}),
		Groups:       []string{},
	}
	if err := writeMeta(dir, m); err != nil {
		return nil, err
	}
	if err := writeIndex(dir, &index{Files: map[string]indexEntry{}}); err != nil {
		return nil, err
	}
	return m, nil
}

// Get returns repository metadata.
func (s *Service) Get(t Type, ns, name string) (*Meta, error) {
	dir, err := s.repoDir(t, ns, name)
	if err != nil {
		return nil, err
	}
	m, err := readMeta(dir)
	if err != nil {
		return nil, err
	}
	s.fillMeta(m, t, ns, name)
	return m, nil
}

// fillMeta repairs metadata written by older versions.
func (s *Service) fillMeta(m *Meta, t Type, ns, name string) {
	if m.ID == "" || !strings.Contains(m.ID, "/") {
		m.ID = ns + "/" + name
	}
	m.Type = t
	m.Namespace = ns
	m.Name = name
	if m.Sha == "" {
		dir, _ := s.repoDir(t, ns, name)
		if idx, err := s.syncIndex(dir); err == nil {
			m.Sha = treeSha(idx)
		}
	}
	if m.Groups == nil {
		m.Groups = []string{}
	}
	if m.IsCached() && m.UpstreamSha != "" {
		m.Sha = m.UpstreamSha
	}
}

// Update persists changed metadata fields (private, description).
func (s *Service) Update(t Type, ns, name string, private *bool, description *string) (*Meta, error) {
	dir, err := s.repoDir(t, ns, name)
	if err != nil {
		return nil, err
	}
	unlock := s.lock(dir)
	defer unlock()
	m, err := readMeta(dir)
	if err != nil {
		return nil, err
	}
	s.fillMeta(m, t, ns, name)
	if private != nil {
		m.Private = *private
	}
	if description != nil {
		m.Description = *description
	}
	m.LastModified = time.Now().UTC()
	if err := writeMeta(dir, m); err != nil {
		return nil, err
	}
	return m, nil
}

// UpdateGroups replaces the set of groups allowed to access the repository.
func (s *Service) UpdateGroups(t Type, ns, name string, groups []string) (*Meta, error) {
	dir, err := s.repoDir(t, ns, name)
	if err != nil {
		return nil, err
	}
	unlock := s.lock(dir)
	defer unlock()
	m, err := readMeta(dir)
	if err != nil {
		return nil, err
	}
	s.fillMeta(m, t, ns, name)
	seen := map[string]bool{}
	m.Groups = []string{}
	for _, g := range groups {
		g = strings.TrimSpace(g)
		if g == "" || seen[g] {
			continue
		}
		seen[g] = true
		m.Groups = append(m.Groups, g)
	}
	sort.Strings(m.Groups)
	m.LastModified = time.Now().UTC()
	if err := writeMeta(dir, m); err != nil {
		return nil, err
	}
	return m, nil
}

// SetDependencies replaces the dependency list of a repository.
func (s *Service) SetDependencies(t Type, ns, name string, deps []Dependency) (*Meta, error) {
	m, err := s.Get(t, ns, name)
	if err != nil {
		return nil, err
	}
	if deps == nil {
		deps = []Dependency{}
	}
	m.Dependencies = deps
	if err := s.SaveMeta(m); err != nil {
		return nil, err
	}
	return s.Get(t, ns, name)
}

// SaveMeta overwrites metadata wholesale (used by remote caches).
func (s *Service) SaveMeta(m *Meta) error {
	dir, err := s.repoDir(m.Type, m.Namespace, m.Name)
	if err != nil {
		return err
	}
	unlock := s.lock(dir)
	defer unlock()
	if err := os.MkdirAll(treeDir(dir), 0o755); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, "index.json")); os.IsNotExist(err) {
		if err := writeIndex(dir, &index{Files: map[string]indexEntry{}}); err != nil {
			return err
		}
	}
	return writeMeta(dir, m)
}

// Snapshot returns metadata and the full file index, for export.
func (s *Service) Snapshot(t Type, ns, name string) (*Meta, []FileInfo, error) {
	m, err := s.Get(t, ns, name)
	if err != nil {
		return nil, nil, err
	}
	files, err := s.Files(t, ns, name)
	if err != nil {
		return nil, nil, err
	}
	return m, files, nil
}

// Import writes metadata and index wholesale (creating the repository if
// needed) and links locally available blobs into the tree. Blobs must
// already be in the blob store.
func (s *Service) Import(ctx context.Context, m *Meta, files []FileInfo) error {
	dir, err := s.repoDir(m.Type, m.Namespace, m.Name)
	if err != nil {
		return err
	}
	unlock := s.lock(dir)
	defer unlock()
	root := treeDir(dir)
	if err := os.RemoveAll(root); err != nil {
		return err
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return err
	}
	idx := &index{Files: map[string]indexEntry{}}
	for _, f := range files {
		cleaned, err := CleanPath(f.Path)
		if err != nil {
			return err
		}
		idx.Files[cleaned] = indexEntry{Sha256: f.Sha256, Size: f.Size, ModTime: f.ModTime}
		if src, ok := s.blobs.LocalPath(f.Sha256); ok {
			dest := filepath.Join(root, filepath.FromSlash(cleaned))
			if err := os.MkdirAll(filepath.Dir(dest), 0o755); err == nil {
				if err := os.Link(src, dest); err != nil {
					_ = copyFile(src, dest)
				}
			}
		}
	}
	cp := *m
	cp.ID = m.Namespace + "/" + m.Name
	if cp.Groups == nil {
		cp.Groups = []string{}
	}
	if !cp.IsCached() {
		cp.Sha = treeSha(idx)
	} else if cp.UpstreamSha != "" {
		cp.Sha = cp.UpstreamSha
	}
	if err := writeIndex(dir, idx); err != nil {
		return err
	}
	return writeMeta(dir, &cp)
}

// ResetTree removes every file from the working tree, keeping metadata.
func (s *Service) ResetTree(t Type, ns, name string) error {
	dir, err := s.repoDir(t, ns, name)
	if err != nil {
		return err
	}
	unlock := s.lock(dir)
	defer unlock()
	if err := os.RemoveAll(treeDir(dir)); err != nil {
		return err
	}
	if err := os.MkdirAll(treeDir(dir), 0o755); err != nil {
		return err
	}
	return writeIndex(dir, &index{Files: map[string]indexEntry{}})
}

// Delete removes a repository and all its files.
func (s *Service) Delete(t Type, ns, name string) error {
	dir, err := s.repoDir(t, ns, name)
	if err != nil {
		return err
	}
	unlock := s.lock(dir)
	defer unlock()
	if _, err := readMeta(dir); err != nil {
		return err
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	// Remove the namespace directory when it becomes empty.
	nsDir := filepath.Dir(dir)
	if entries, err := os.ReadDir(nsDir); err == nil && len(entries) == 0 {
		os.Remove(nsDir)
	}
	return nil
}

// List returns repositories of the given type, or all types when t is empty.
func (s *Service) List(t Type) ([]*Meta, error) {
	types := AllTypes
	if t != "" {
		types = []Type{t}
	}
	var out []*Meta
	for _, typ := range types {
		typeDir := filepath.Join(s.root, string(typ))
		nsEntries, err := os.ReadDir(typeDir)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		for _, nsEntry := range nsEntries {
			if !nsEntry.IsDir() {
				continue
			}
			repoEntries, err := os.ReadDir(filepath.Join(typeDir, nsEntry.Name()))
			if err != nil {
				continue
			}
			for _, repoEntry := range repoEntries {
				if !repoEntry.IsDir() {
					continue
				}
				m, err := readMeta(filepath.Join(typeDir, nsEntry.Name(), repoEntry.Name()))
				if err != nil {
					continue
				}
				s.fillMeta(m, typ, nsEntry.Name(), repoEntry.Name())
				out = append(out, m)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// ResolveRevision checks that rev names the current tree ("main" or its sha).
func (s *Service) ResolveRevision(m *Meta, rev string) error {
	if rev == "" || rev == DefaultBranch || rev == m.Sha {
		return nil
	}
	return ErrRevision
}

// syncIndex returns the repository index. index.json is authoritative; a
// repository written by an older version (files under main/ but no index)
// is imported once: every file is stored in the blob store and indexed.
func (s *Service) syncIndex(repoDir string) (*index, error) {
	if _, err := os.Stat(filepath.Join(repoDir, "index.json")); err == nil {
		return readIndex(repoDir)
	}
	idx := &index{Files: map[string]indexEntry{}}
	root := treeDir(repoDir)
	err := filepath.Walk(root, func(p string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			if os.IsNotExist(walkErr) {
				return nil
			}
			return walkErr
		}
		if info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		oid, size, err := s.blobs.StoreReader(context.Background(), f)
		f.Close()
		if err != nil {
			return err
		}
		idx.Files[filepath.ToSlash(rel)] = indexEntry{Sha256: oid, Size: size, ModTime: info.ModTime()}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := writeIndex(repoDir, idx); err != nil {
		return nil, err
	}
	return idx, nil
}

// treeSha derives a stable 40-hex commit id from the index contents.
func treeSha(idx *index) string {
	paths := make([]string, 0, len(idx.Files))
	for p := range idx.Files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	h := sha1.New()
	for _, p := range paths {
		e := idx.Files[p]
		fmt.Fprintf(h, "%s\x00%s\x00%d\n", p, e.Sha256, e.Size)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// commit refreshes metadata after the tree changed. Caller holds the lock.
func (s *Service) commit(repoDir string, t Type, ns, name string) (*Meta, error) {
	idx, err := s.syncIndex(repoDir)
	if err != nil {
		return nil, err
	}
	m, err := readMeta(repoDir)
	if err != nil {
		return nil, err
	}
	s.fillMeta(m, t, ns, name)
	if m.IsCached() {
		// A cache mirrors the upstream commit; filling it in does not
		// create a new revision.
		m.Sha = m.UpstreamSha
	} else {
		m.Sha = treeSha(idx)
		m.LastModified = time.Now().UTC()
	}
	if err := writeMeta(repoDir, m); err != nil {
		return nil, err
	}
	return m, nil
}

// Files lists every file in the repository with its digest.
func (s *Service) Files(t Type, ns, name string) ([]FileInfo, error) {
	dir, err := s.repoDir(t, ns, name)
	if err != nil {
		return nil, err
	}
	if _, err := readMeta(dir); err != nil {
		return nil, err
	}
	unlock := s.lock(dir)
	idx, err := s.syncIndex(dir)
	unlock()
	if err != nil {
		return nil, err
	}
	out := make([]FileInfo, 0, len(idx.Files))
	for p, e := range idx.Files {
		out = append(out, FileInfo{Path: p, Size: e.Size, Sha256: e.Sha256, ModTime: e.ModTime})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

// Tree lists entries under sub (empty for the root). When recursive is
// false only direct children are returned, with directories collapsed.
func (s *Service) Tree(t Type, ns, name, rev, sub string, recursive bool) ([]Entry, error) {
	m, err := s.Get(t, ns, name)
	if err != nil {
		return nil, err
	}
	if err := s.ResolveRevision(m, rev); err != nil {
		return nil, err
	}
	files, err := s.Files(t, ns, name)
	if err != nil {
		return nil, err
	}
	prefix := ""
	if sub != "" {
		cleaned, err := CleanPath(sub)
		if err != nil {
			return nil, err
		}
		prefix = cleaned + "/"
	}
	entries := []Entry{}
	dirs := map[string]bool{}
	for _, f := range files {
		if !strings.HasPrefix(f.Path, prefix) {
			continue
		}
		rest := strings.TrimPrefix(f.Path, prefix)
		if !recursive {
			if i := strings.Index(rest, "/"); i >= 0 {
				d := prefix + rest[:i]
				if !dirs[d] {
					dirs[d] = true
					entries = append(entries, Entry{Type: "directory", Path: d, Oid: dirOid(d)})
				}
				continue
			}
		}
		entries = append(entries, s.entryFor(f))
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	return entries, nil
}

func dirOid(p string) string {
	sum := sha1.Sum([]byte("tree:" + p))
	return hex.EncodeToString(sum[:])
}

func (s *Service) entryFor(f FileInfo) Entry {
	e := Entry{Type: "file", Path: f.Path, Oid: f.Sha256, Size: f.Size}
	if f.Size > s.lfsThreshold {
		e.LFS = &LFSInfo{Oid: f.Sha256, Sha256: f.Sha256, Size: f.Size, PointerSize: 134}
	}
	return e
}

// Stat returns info for one file without opening it.
func (s *Service) Stat(t Type, ns, name, rev, p string) (*Meta, *FileInfo, error) {
	m, err := s.Get(t, ns, name)
	if err != nil {
		return nil, nil, err
	}
	if err := s.ResolveRevision(m, rev); err != nil {
		return nil, nil, err
	}
	cleaned, err := CleanPath(p)
	if err != nil {
		return nil, nil, err
	}
	files, err := s.Files(t, ns, name)
	if err != nil {
		return nil, nil, err
	}
	for _, f := range files {
		if f.Path == cleaned {
			return m, &f, nil
		}
	}
	return nil, nil, ErrFileMissing
}

// Open opens a file for reading from the blob store. The caller must close it.
func (s *Service) Open(ctx context.Context, t Type, ns, name, rev, p string) (io.ReadSeekCloser, *Meta, *FileInfo, error) {
	m, info, err := s.Stat(t, ns, name, rev, p)
	if err != nil {
		return nil, nil, nil, err
	}
	f, err := s.blobs.Open(ctx, info.Sha256)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("open %s: %w", info.Path, err)
	}
	return f, m, info, nil
}

// WriteFile stores r as path p, replacing any existing file.
func (s *Service) WriteFile(ctx context.Context, t Type, ns, name, p string, r io.Reader) (*Meta, *FileInfo, error) {
	oid, size, err := s.blobs.StoreReader(ctx, r)
	if err != nil {
		return nil, nil, err
	}
	m, infos, err := s.Apply(ctx, t, ns, name, []Op{{Kind: OpPut, Path: p, Oid: oid, Size: size}})
	if err != nil {
		return nil, nil, err
	}
	return m, &infos[0], nil
}

// WriteBlob links an existing blob into the tree at path p.
func (s *Service) WriteBlob(ctx context.Context, t Type, ns, name, p, oid string) (*Meta, *FileInfo, error) {
	ops := []Op{{Kind: OpPut, Path: p, Oid: oid}}
	m, infos, err := s.Apply(ctx, t, ns, name, ops)
	if err != nil {
		return nil, nil, err
	}
	return m, &infos[0], nil
}

// OpKind is a tree mutation type.
type OpKind string

// Supported mutations.
const (
	OpPut          OpKind = "put"
	OpDeleteFile   OpKind = "deleteFile"
	OpDeleteFolder OpKind = "deleteFolder"
)

// Op is one tree mutation applied atomically with others in Apply.
type Op struct {
	Kind OpKind
	Path string
	Oid  string // blob digest for OpPut
	Size int64  // optional for OpPut; looked up when zero
}

// Apply performs ops in order under the repository lock, then recomputes
// the commit sha. The index is the source of truth; when the blob store
// can provide a local file, it is also hard linked into main/ so the tree
// stays browsable on disk. It returns FileInfo for every OpPut, in order.
func (s *Service) Apply(ctx context.Context, t Type, ns, name string, ops []Op) (*Meta, []FileInfo, error) {
	dir, err := s.repoDir(t, ns, name)
	if err != nil {
		return nil, nil, err
	}
	unlock := s.lock(dir)
	defer unlock()
	if _, err := readMeta(dir); err != nil {
		return nil, nil, err
	}
	idx, err := s.syncIndex(dir)
	if err != nil {
		return nil, nil, err
	}
	root := treeDir(dir)
	var infos []FileInfo
	for _, op := range ops {
		cleaned, err := CleanPath(op.Path)
		if err != nil {
			return nil, nil, err
		}
		dest := filepath.Join(root, filepath.FromSlash(cleaned))
		switch op.Kind {
		case OpPut:
			size := op.Size
			if size <= 0 {
				size, err = s.blobSize(ctx, op.Oid)
				if err != nil {
					return nil, nil, fmt.Errorf("blob %s: %w", op.Oid, err)
				}
			}
			now := time.Now().UTC()
			idx.Files[cleaned] = indexEntry{Sha256: op.Oid, Size: size, ModTime: now}
			if src, ok := s.blobs.LocalPath(op.Oid); ok {
				if err := os.MkdirAll(filepath.Dir(dest), 0o755); err == nil {
					os.Remove(dest)
					if err := os.Link(src, dest); err != nil {
						_ = copyFile(src, dest)
					}
				}
			} else {
				os.Remove(dest)
			}
			infos = append(infos, FileInfo{Path: cleaned, Size: size, Sha256: op.Oid, ModTime: now})
		case OpDeleteFile:
			delete(idx.Files, cleaned)
			if err := os.Remove(dest); err != nil && !os.IsNotExist(err) {
				return nil, nil, err
			}
			pruneEmptyDirs(filepath.Dir(dest), root)
		case OpDeleteFolder:
			for p := range idx.Files {
				if strings.HasPrefix(p, cleaned+"/") {
					delete(idx.Files, p)
				}
			}
			if err := os.RemoveAll(dest); err != nil {
				return nil, nil, err
			}
			pruneEmptyDirs(filepath.Dir(dest), root)
		default:
			return nil, nil, fmt.Errorf("unknown op %q", op.Kind)
		}
	}
	if err := writeIndex(dir, idx); err != nil {
		return nil, nil, err
	}
	m, err := s.commit(dir, t, ns, name)
	if err != nil {
		return nil, nil, err
	}
	return m, infos, nil
}

// blobSize determines a blob's size without reading it fully.
func (s *Service) blobSize(ctx context.Context, oid string) (int64, error) {
	if p, ok := s.blobs.LocalPath(oid); ok {
		st, err := os.Stat(p)
		if err == nil {
			return st.Size(), nil
		}
	}
	f, err := s.blobs.Open(ctx, oid)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return f.Seek(0, io.SeekEnd)
}

func pruneEmptyDirs(dir, stop string) {
	for dir != stop && strings.HasPrefix(dir, stop) {
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) > 0 {
			return
		}
		if err := os.Remove(dir); err != nil {
			return
		}
		dir = filepath.Dir(dir)
	}
}

func copyFile(src, dest string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// Stats aggregates counts and sizes across all repositories.
func (s *Service) Stats() (*Stats, error) {
	st := &Stats{Repositories: map[Type]int{}, Bytes: map[Type]int64{}}
	repos, err := s.List("")
	if err != nil {
		return nil, err
	}
	for _, m := range repos {
		st.Repositories[m.Type]++
		if m.Private {
			st.Private++
		} else {
			st.Public++
		}
		files, err := s.Files(m.Type, m.Namespace, m.Name)
		if err != nil {
			continue
		}
		for _, f := range files {
			st.Bytes[m.Type] += f.Size
			st.Files++
		}
	}
	return st, nil
}
