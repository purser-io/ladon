package apt

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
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

// Errors.
var (
	ErrNotFound    = errors.New("apt repository not found")
	ErrExists      = errors.New("apt repository already exists")
	ErrInvalidName = errors.New("invalid name")
	ErrPkgNotFound = errors.New("package not found")
	ErrInvalidPath = errors.New("invalid path")
)

var (
	nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	distRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
)

// Package is one .deb in a hosted repository.
type Package struct {
	Distribution string    `json:"distribution"`
	Component    string    `json:"component"`
	Architecture string    `json:"architecture"`
	Name         string    `json:"name"`
	Version      string    `json:"version"`
	Filename     string    `json:"filename"` // pool/... relative to the repo root
	Size         int64     `json:"size"`
	SHA256       string    `json:"sha256"`
	SHA1         string    `json:"sha1"`
	MD5          string    `json:"md5"`
	Control      string    `json:"control"` // paragraph without Filename/Size/hashes
	UploadedAt   time.Time `json:"uploadedAt"`
	UploadedBy   string    `json:"uploadedBy,omitempty"`
}

// Repo is a hosted APT repository.
type Repo struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Private     bool   `json:"private"`
	// Architectures to publish when the repository holds only
	// "Architecture: all" packages. Concrete architectures are added as
	// packages for them are uploaded.
	DefaultArchitectures []string  `json:"defaultArchitectures"`
	CreatedAt            time.Time `json:"createdAt"`
	UpdatedAt            time.Time `json:"updatedAt"`
	Packages             []Package `json:"packages"`
}

// Summary is the listing view of a repository.
type Summary struct {
	Name          string    `json:"name"`
	Description   string    `json:"description,omitempty"`
	Private       bool      `json:"private"`
	Packages      int       `json:"packages"`
	Bytes         int64     `json:"bytes"`
	Distributions []string  `json:"distributions"`
	Components    []string  `json:"components"`
	Architectures []string  `json:"architectures"`
	CreatedAt     time.Time `json:"createdAt"`
	UpdatedAt     time.Time `json:"updatedAt"`
}

// Service manages hosted repositories under root (storage/apt).
type Service struct {
	root   string
	blobs  storage.Storage
	signer *Signer
	origin string
	// uploadCheck vets an uploaded package (vulnerability gate).
	uploadCheck func(ctx context.Context, repo, filename, hash string, size int64) error

	mu    sync.Mutex
	locks map[string]*sync.Mutex
}

// SetUploadCheck installs a check every uploaded package must pass
// before it is published.
func (s *Service) SetUploadCheck(fn func(ctx context.Context, repo, filename, hash string, size int64) error) {
	s.uploadCheck = fn
}

// New creates the service; origin is used in Release files.
func New(root string, blobs storage.Storage, signer *Signer, origin string) (*Service, error) {
	if err := os.MkdirAll(root, 0o755); err != nil {
		return nil, err
	}
	if origin == "" {
		origin = "Ladon"
	}
	return &Service{root: root, blobs: blobs, signer: signer, origin: origin, locks: map[string]*sync.Mutex{}}, nil
}

// Signer returns the repository signing key.
func (s *Service) Signer() *Signer { return s.signer }

func (s *Service) lock(name string) func() {
	s.mu.Lock()
	m, ok := s.locks[name]
	if !ok {
		m = &sync.Mutex{}
		s.locks[name] = m
	}
	s.mu.Unlock()
	m.Lock()
	unlockFile, err := lockfile.Lock(filepath.Join(s.root, ".locks", name+".lock"))
	if err != nil {
		return m.Unlock
	}
	return func() {
		unlockFile()
		m.Unlock()
	}
}

func (s *Service) dir(name string) (string, error) {
	if !nameRe.MatchString(name) {
		return "", ErrInvalidName
	}
	return filepath.Join(s.root, name), nil
}

func (s *Service) load(name string) (*Repo, error) {
	dir, err := s.dir(name)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join(dir, "repo.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	var r Repo
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, err
	}
	if r.Packages == nil {
		r.Packages = []Package{}
	}
	return &r, nil
}

func (s *Service) save(r *Repo) error {
	dir, _ := s.dir(r.Name)
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, "repo.json.tmp")
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "repo.json"))
}

// Exists reports whether a hosted repository with the name exists.
func (s *Service) Exists(name string) bool {
	_, err := s.load(name)
	return err == nil
}

// List returns summaries of every repository.
func (s *Service) List() ([]Summary, error) {
	entries, err := os.ReadDir(s.root)
	if err != nil {
		return nil, err
	}
	var out []Summary
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		r, err := s.load(e.Name())
		if err != nil {
			continue
		}
		out = append(out, r.Summary())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	if out == nil {
		out = []Summary{}
	}
	return out, nil
}

// Summary builds the listing view.
func (r *Repo) Summary() Summary {
	s := Summary{Name: r.Name, Description: r.Description, Private: r.Private, Packages: len(r.Packages), CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}
	dists, comps, arches := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, p := range r.Packages {
		s.Bytes += p.Size
		dists[p.Distribution] = true
		comps[p.Component] = true
		arches[p.Architecture] = true
	}
	s.Distributions, s.Components, s.Architectures = keys(dists), keys(comps), keys(arches)
	return s
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Get returns a repository with its packages.
func (s *Service) Get(name string) (*Repo, error) { return s.load(name) }

// Create makes an empty repository.
func (s *Service) Create(name, description string, private bool) (*Repo, error) {
	dir, err := s.dir(name)
	if err != nil {
		return nil, err
	}
	unlock := s.lock(name)
	defer unlock()
	if _, err := s.load(name); err == nil {
		return nil, ErrExists
	}
	if err := os.MkdirAll(filepath.Join(dir, "pool"), 0o755); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	r := &Repo{Name: name, Description: description, Private: private, DefaultArchitectures: []string{"amd64", "arm64"}, CreatedAt: now, UpdatedAt: now, Packages: []Package{}}
	if err := s.save(r); err != nil {
		return nil, err
	}
	return r, nil
}

// Update changes description and visibility.
func (s *Service) Update(name string, description *string, private *bool) (*Repo, error) {
	unlock := s.lock(name)
	defer unlock()
	r, err := s.load(name)
	if err != nil {
		return nil, err
	}
	if description != nil {
		r.Description = *description
	}
	if private != nil {
		r.Private = *private
	}
	r.UpdatedAt = time.Now().UTC()
	return r, s.save(r)
}

// Delete removes a repository and its files.
func (s *Service) Delete(name string) error {
	dir, err := s.dir(name)
	if err != nil {
		return err
	}
	unlock := s.lock(name)
	defer unlock()
	if _, err := s.load(name); err != nil {
		return err
	}
	return os.RemoveAll(dir)
}

// poolPath follows the Debian pool layout.
func poolPath(component string, c *Control) string {
	source := c.Values["Source"]
	if source == "" {
		source = c.Package
	}
	if i := strings.IndexByte(source, ' '); i > 0 {
		source = source[:i]
	}
	prefix := source[:1]
	if strings.HasPrefix(source, "lib") && len(source) > 3 {
		prefix = source[:4]
	}
	file := fmt.Sprintf("%s_%s_%s.deb", c.Package, strings.ReplaceAll(c.Version, ":", "%3a"), c.Arch)
	return path.Join("pool", component, prefix, source, file)
}

// AddPackage stores a .deb and republishes the distribution's indexes.
func (s *Service) AddPackage(ctx context.Context, name, dist, component, uploader string, body io.Reader) (*Package, error) {
	if !distRe.MatchString(dist) || !nameRe.MatchString(component) {
		return nil, fmt.Errorf("%w: distribution and component must match %s", ErrInvalidName, nameRe)
	}
	unlock := s.lock(name)
	defer unlock()
	r, err := s.load(name)
	if err != nil {
		return nil, err
	}
	oid, size, err := s.blobs.StoreReader(ctx, body)
	if err != nil {
		return nil, err
	}
	f, err := s.blobs.Open(ctx, oid)
	if err != nil {
		return nil, err
	}
	ctl, perr := ParseDeb(f)
	if perr != nil {
		f.Close()
		return nil, fmt.Errorf("invalid .deb: %w", perr)
	}
	if s.uploadCheck != nil {
		if err := s.uploadCheck(ctx, name, path.Base(poolPath(component, ctl)), oid, size); err != nil {
			f.Close()
			return nil, err
		}
	}
	md5h, sha1h := md5.New(), sha1.New()
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return nil, err
	}
	io.Copy(io.MultiWriter(md5h, sha1h), f)
	f.Close()

	pkg := Package{
		Distribution: dist, Component: component, Architecture: ctl.Arch,
		Name: ctl.Package, Version: ctl.Version,
		Filename: poolPath(component, ctl), Size: size, SHA256: oid,
		SHA1: hex.EncodeToString(sha1h.Sum(nil)), MD5: hex.EncodeToString(md5h.Sum(nil)),
		Control:    ctl.String("Filename", "Size", "MD5sum", "SHA1", "SHA256"),
		UploadedAt: time.Now().UTC(), UploadedBy: uploader,
	}
	// Replace any existing entry for the same package/version/arch in this dist+component.
	kept := r.Packages[:0]
	for _, p := range r.Packages {
		if p.Distribution == dist && p.Component == component && p.Architecture == pkg.Architecture && p.Name == pkg.Name && p.Version == pkg.Version {
			continue
		}
		kept = append(kept, p)
	}
	r.Packages = append(kept, pkg)
	r.UpdatedAt = time.Now().UTC()
	if err := s.publish(r, dist); err != nil {
		return nil, err
	}
	if err := s.save(r); err != nil {
		return nil, err
	}
	return &pkg, nil
}

// RemovePackage deletes one package version and republishes.
func (s *Service) RemovePackage(name, dist, component, arch, pkgName, version string) error {
	unlock := s.lock(name)
	defer unlock()
	r, err := s.load(name)
	if err != nil {
		return err
	}
	var removed *Package
	kept := r.Packages[:0]
	for i := range r.Packages {
		p := r.Packages[i]
		if removed == nil && p.Distribution == dist && p.Component == component && p.Architecture == arch && p.Name == pkgName && p.Version == version {
			cp := p
			removed = &cp
			continue
		}
		kept = append(kept, p)
	}
	if removed == nil {
		return ErrPkgNotFound
	}
	r.Packages = kept
	r.UpdatedAt = time.Now().UTC()
	if err := s.publish(r, dist); err != nil {
		return err
	}
	return s.save(r)
}

// publish regenerates dists/<dist>/... for a repository.
func (s *Service) publish(r *Repo, dist string) error {
	dir, _ := s.dir(r.Name)
	distDir := filepath.Join(dir, "dists", dist)
	if err := os.RemoveAll(distDir); err != nil {
		return err
	}
	byComp := map[string][]Package{}
	arches := map[string]bool{}
	for _, p := range r.Packages {
		if p.Distribution != dist {
			continue
		}
		byComp[p.Component] = append(byComp[p.Component], p)
		if p.Architecture != "all" {
			arches[p.Architecture] = true
		}
	}
	if len(byComp) == 0 {
		return nil // distribution is now empty; indexes removed
	}
	if len(arches) == 0 {
		for _, a := range r.DefaultArchitectures {
			arches[a] = true
		}
	}
	compSet := map[string]bool{}
	for c := range byComp {
		compSet[c] = true
	}
	archList, compList := keys(arches), keys(compSet)

	type indexFile struct {
		rel  string
		data []byte
	}
	var files []indexFile
	for _, comp := range compList {
		for _, arch := range archList {
			pkgs := make([]Package, 0)
			for _, p := range byComp[comp] {
				if p.Architecture == arch || p.Architecture == "all" {
					pkgs = append(pkgs, p)
				}
			}
			sort.Slice(pkgs, func(i, j int) bool {
				if pkgs[i].Name != pkgs[j].Name {
					return pkgs[i].Name < pkgs[j].Name
				}
				return pkgs[i].Version < pkgs[j].Version
			})
			var buf bytes.Buffer
			for _, p := range pkgs {
				buf.WriteString(p.Control)
				fmt.Fprintf(&buf, "Filename: %s\nSize: %d\nMD5sum: %s\nSHA1: %s\nSHA256: %s\n\n", p.Filename, p.Size, p.MD5, p.SHA1, p.SHA256)
			}
			base := path.Join(comp, "binary-"+arch)
			files = append(files, indexFile{base + "/Packages", buf.Bytes()})
			var gz bytes.Buffer
			zw := gzip.NewWriter(&gz)
			zw.Write(buf.Bytes())
			zw.Close()
			files = append(files, indexFile{base + "/Packages.gz", gz.Bytes()})
			compRelease := fmt.Sprintf("Archive: %s\nComponent: %s\nOrigin: %s\nLabel: %s\nArchitecture: %s\n", dist, comp, s.origin, s.origin, arch)
			files = append(files, indexFile{base + "/Release", []byte(compRelease)})
		}
	}

	var release bytes.Buffer
	fmt.Fprintf(&release, "Origin: %s\nLabel: %s\nSuite: %s\nCodename: %s\nDate: %s\nArchitectures: %s\nComponents: %s\nDescription: %s repository %s\n",
		s.origin, s.origin, dist, dist, time.Now().UTC().Format("Mon, 02 Jan 2006 15:04:05 UTC"), strings.Join(archList, " "), strings.Join(compList, " "), s.origin, r.Name)
	for _, h := range []struct {
		name string
		fn   func([]byte) string
	}{
		{"MD5Sum", func(b []byte) string { x := md5.Sum(b); return hex.EncodeToString(x[:]) }},
		{"SHA1", func(b []byte) string { x := sha1.Sum(b); return hex.EncodeToString(x[:]) }},
		{"SHA256", func(b []byte) string { x := sha256.Sum256(b); return hex.EncodeToString(x[:]) }},
	} {
		fmt.Fprintf(&release, "%s:\n", h.name)
		for _, f := range files {
			fmt.Fprintf(&release, " %s %16d %s\n", h.fn(f.data), len(f.data), f.rel)
		}
	}
	files = append(files, indexFile{"Release", release.Bytes()})
	if s.signer != nil {
		in, err := s.signer.ClearSign(release.Bytes())
		if err != nil {
			return err
		}
		sig, err := s.signer.DetachSign(release.Bytes())
		if err != nil {
			return err
		}
		files = append(files, indexFile{"InRelease", in}, indexFile{"Release.gpg", sig})
	}
	for _, f := range files {
		dest := filepath.Join(distDir, filepath.FromSlash(f.rel))
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(dest, f.data, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// Import writes a repository wholesale (packages must already be in the
// blob store) and republishes every distribution with this server's key.
func (s *Service) Import(r *Repo) error {
	dir, err := s.dir(r.Name)
	if err != nil {
		return err
	}
	unlock := s.lock(r.Name)
	defer unlock()
	if err := os.MkdirAll(filepath.Join(dir, "pool"), 0o755); err != nil {
		return err
	}
	if r.Packages == nil {
		r.Packages = []Package{}
	}
	if len(r.DefaultArchitectures) == 0 {
		r.DefaultArchitectures = []string{"amd64", "arm64"}
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now().UTC()
	}
	r.UpdatedAt = time.Now().UTC()
	os.RemoveAll(filepath.Join(dir, "dists"))
	dists := map[string]bool{}
	for _, p := range r.Packages {
		dists[p.Distribution] = true
	}
	for d := range dists {
		if err := s.publish(r, d); err != nil {
			return err
		}
	}
	return s.save(r)
}

// Blobs exposes the blob store (package contents live there).
func (s *Service) Blobs() storage.Storage { return s.blobs }

// PackageByFilename finds the package stored at a pool path.
func (s *Service) PackageByFilename(name, rel string) (*Package, error) {
	r, err := s.load(name)
	if err != nil {
		return nil, err
	}
	cleaned, err := CleanPath(rel)
	if err != nil {
		return nil, err
	}
	for i := range r.Packages {
		if r.Packages[i].Filename == cleaned {
			return &r.Packages[i], nil
		}
	}
	return nil, ErrPkgNotFound
}

// FilePath resolves a repository-relative path for serving.
func (s *Service) FilePath(name, rel string) (string, error) {
	dir, err := s.dir(name)
	if err != nil {
		return "", err
	}
	if _, err := s.load(name); err != nil {
		return "", err
	}
	cleaned, err := CleanPath(rel)
	if err != nil {
		return "", err
	}
	if cleaned == "repo.json" || cleaned == "repo.json.tmp" {
		return "", ErrInvalidPath
	}
	return filepath.Join(dir, filepath.FromSlash(cleaned)), nil
}

// CleanPath normalises a relative URL path and rejects traversal.
func CleanPath(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", ErrInvalidPath
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return "", ErrInvalidPath
		}
	}
	cleaned := strings.TrimPrefix(path.Clean("/"+p), "/")
	if cleaned == "" || cleaned == "." {
		return "", ErrInvalidPath
	}
	return cleaned, nil
}
