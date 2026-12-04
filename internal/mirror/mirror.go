// Package mirror copies a complete repository from an upstream Hub (through
// a configured remote) into a hosted repository on this server, as a
// background job with progress. It replaces the old browser-side import,
// which could not handle multi-gigabyte files.
package mirror

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"ladon/internal/jobs"
	"ladon/internal/remote"
	"ladon/internal/repo"
	"ladon/internal/storage"
)

// Params describes an import.
type Params struct {
	// Remote is the name of the HuggingFace remote to fetch through
	// (empty: the first enabled one).
	Remote string `json:"remote"`
	// Source is the upstream repository id, namespace/name.
	Source   string    `json:"source"`
	RepoType repo.Type `json:"repoType"`
	// Target namespace and name on this server (default: the source's).
	TargetNamespace string `json:"targetNamespace"`
	TargetName      string `json:"targetName"`
	Private         bool   `json:"private"`
	// Overwrite replaces an existing target of the same name.
	Overwrite bool `json:"overwrite"`
	// Include/Exclude are glob patterns on file paths (huggingface-cli
	// style, e.g. "original/*", "*.safetensors"). Empty Include = all files.
	Include []string `json:"include,omitempty"`
	Exclude []string `json:"exclude,omitempty"`
}

// MatchPattern reports whether path matches a glob where "*" spans
// directory separators and "?" matches one character.
func MatchPattern(pattern, path string) bool {
	pattern = strings.TrimPrefix(pattern, "/")
	var b strings.Builder
	b.WriteString("^")
	for _, r := range pattern {
		switch r {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		return false
	}
	return re.MatchString(path)
}

// Selected applies Include/Exclude to a path.
func (p Params) Selected(path string) bool {
	if len(p.Include) > 0 {
		ok := false
		for _, pat := range p.Include {
			if MatchPattern(pat, path) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	for _, pat := range p.Exclude {
		if MatchPattern(pat, path) {
			return false
		}
	}
	return true
}

// Result summarises a finished import.
type Result struct {
	Repository  string `json:"repository"`
	UpstreamSha string `json:"upstreamSha"`
	Files       int    `json:"files"`
	Bytes       int64  `json:"bytes"`
	Reused      int    `json:"reused"`  // files already cached before the import
	Skipped     int    `json:"skipped"` // files left out by include/exclude
}

// ErrNoSpace is returned when the storage volume cannot hold the import.
var ErrNoSpace = errors.New("not enough free space")

// freeSpace is overridable in tests.
var freeSpace = storage.FreeBytes

// Errors.
var (
	ErrNoRemote = errors.New("no enabled HuggingFace remote to import through")
	ErrExists   = errors.New("target repository already exists")
	ErrInvalid  = errors.New("invalid import request")
)

// Service runs imports.
type Service struct {
	repos      *repo.Service
	remotes    *remote.Manager
	jobs       *jobs.Store
	storageDir string
}

// New creates the service. storageDir is checked for free space.
func New(repos *repo.Service, remotes *remote.Manager, jobs *jobs.Store, storageDir string) *Service {
	return &Service{repos: repos, remotes: remotes, jobs: jobs, storageDir: storageDir}
}

// DefaultRemote picks the first enabled, online HuggingFace remote.
func (s *Service) DefaultRemote() (remote.Config, bool) {
	for _, c := range s.remotes.Store().List() {
		if c.IsHuggingFace() && c.Enabled && !c.Offline {
			return c, true
		}
	}
	return remote.Config{}, false
}

// Start validates p and launches the import job.
func (s *Service) Start(p Params) (*jobs.Job, error) {
	src := strings.Trim(strings.TrimSpace(p.Source), "/")
	ns, name, ok := strings.Cut(src, "/")
	if !ok || ns == "" || name == "" {
		return nil, fmt.Errorf("%w: source must be namespace/name", ErrInvalid)
	}
	if p.RepoType == "" {
		p.RepoType = repo.Model
	}
	if p.RepoType != repo.Model && p.RepoType != repo.Dataset && p.RepoType != repo.Space {
		return nil, fmt.Errorf("%w: unknown repository type %q", ErrInvalid, p.RepoType)
	}
	if p.TargetNamespace == "" {
		p.TargetNamespace = ns
	}
	if p.TargetName == "" {
		p.TargetName = name
	}
	if err := repo.ValidateName(p.TargetNamespace); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if err := repo.ValidateName(p.TargetName); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	var cfg remote.Config
	if p.Remote != "" {
		c, err := s.remotes.Store().Get(p.Remote)
		if err != nil {
			return nil, err
		}
		if !c.IsHuggingFace() {
			return nil, fmt.Errorf("%w: remote %s is not a HuggingFace remote", ErrInvalid, p.Remote)
		}
		cfg = c
	} else {
		c, ok := s.DefaultRemote()
		if !ok {
			return nil, ErrNoRemote
		}
		cfg = c
	}
	p.Remote = cfg.Name
	p.Source = ns + "/" + name
	if _, err := s.repos.Get(p.RepoType, p.TargetNamespace, p.TargetName); err == nil && !p.Overwrite {
		return nil, ErrExists
	}
	target := string(p.RepoType) + "/" + p.TargetNamespace + "/" + p.TargetName
	return s.jobs.Start("import", target, fmt.Sprintf("Import %s from %s", p.Source, cfg.Name), p, func(ctx context.Context, update func(func(*jobs.Job))) error {
		return s.run(ctx, cfg, p, update)
	})
}

func (s *Service) run(ctx context.Context, cfg remote.Config, p Params, update func(func(*jobs.Job))) error {
	ns, name, _ := strings.Cut(p.Source, "/")
	update(func(j *jobs.Job) { j.Phase = "reading upstream metadata" })
	hit, err := s.remotes.Lookup(ctx, cfg.Name, p.RepoType, ns, name)
	if err != nil {
		return fmt.Errorf("upstream %s: %w", p.Source, err)
	}
	var files []repo.UpstreamFile
	skipped := 0
	var needed int64
	for _, f := range hit.Meta.UpstreamFiles {
		if !p.Selected(f.Path) {
			skipped++
			continue
		}
		files = append(files, f)
		if !s.remotes.IsCachedFile(ctx, hit, f.Path) {
			needed += f.Size
		}
	}
	if len(files) == 0 {
		return fmt.Errorf("%w: no files match the include/exclude patterns", ErrInvalid)
	}
	if free := freeSpace(s.storageDir); free >= 0 && needed > free-(512<<20) {
		return fmt.Errorf("%w: %.1f GB to download but only %.1f GB free on %s (exclude large folders such as original/* or metal/*, or free space)", ErrNoSpace, float64(needed)/1e9, float64(free)/1e9, s.storageDir)
	}
	update(func(j *jobs.Job) { j.Total = len(files); j.Phase = "downloading" })
	var bytes int64
	reused := 0
	for i, f := range files {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		update(func(j *jobs.Job) { j.Done = i; j.Phase = "downloading " + f.Path })
		n, err := s.remotes.Prefetch(ctx, hit, f.Path)
		if err != nil {
			return fmt.Errorf("%s: %w", f.Path, err)
		}
		if n == 0 {
			reused++
		}
		bytes += n
		update(func(j *jobs.Job) { j.Bytes = bytes })
	}
	update(func(j *jobs.Job) { j.Done = len(files); j.Phase = "creating repository" })
	meta, all, err := hit.Cache.Snapshot(p.RepoType, ns, name)
	if err != nil {
		return err
	}
	// Keep only the selected files (the cache may hold more from earlier use).
	byPath := map[string]repo.FileInfo{}
	for _, f := range all {
		byPath[f.Path] = f
	}
	cached := make([]repo.FileInfo, 0, len(files))
	for _, f := range files {
		fi, ok := byPath[f.Path]
		if !ok {
			return fmt.Errorf("%s is not cached after download", f.Path)
		}
		cached = append(cached, fi)
	}
	now := time.Now().UTC()
	target := &repo.Meta{
		ID: p.TargetNamespace + "/" + p.TargetName, Type: p.RepoType, Namespace: p.TargetNamespace, Name: p.TargetName,
		Private: p.Private, Description: fmt.Sprintf("Imported from %s %s @ %s", cfg.Name, p.Source, shortSha(hit.Meta.UpstreamSha)),
		CreatedAt: now, LastModified: meta.LastModified, Groups: []string{},
	}
	if existing, err := s.repos.Get(p.RepoType, p.TargetNamespace, p.TargetName); err == nil {
		target.CreatedAt = existing.CreatedAt
		target.Groups = existing.Groups
		target.Private = existing.Private
		target.Dependencies = existing.Dependencies
	}
	if target.LastModified.IsZero() {
		target.LastModified = now
	}
	if err := s.repos.Import(ctx, target, cached); err != nil {
		return err
	}
	update(func(j *jobs.Job) {
		j.Result = Result{Repository: target.ID, UpstreamSha: hit.Meta.UpstreamSha, Files: len(cached), Bytes: bytes, Reused: reused, Skipped: skipped}
	})
	return nil
}

func shortSha(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
