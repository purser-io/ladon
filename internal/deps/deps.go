// Package deps resolves a repository's external dependencies: other Hub
// repositories (cached through remotes), files fetched from URLs (served
// under /files) and Python packages (cached by the PyPI proxy). It reports
// what is cached and fetches what is missing, so a model such as gpt-oss can
// be used from a network that only reaches this server.
package deps

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"ladon/internal/files"
	"ladon/internal/jobs"
	"ladon/internal/pypi"
	"ladon/internal/remote"
	"ladon/internal/repo"
)

// States of one dependency.
const (
	StateCached  = "cached"
	StatePartial = "partial"
	StateMissing = "missing"
	StateError   = "error"
)

// Status is the resolved state of one dependency.
type Status struct {
	Key       string            `json:"key"`
	Kind      string            `json:"kind"`
	State     string            `json:"state"`
	Files     int               `json:"files"`
	Cached    int               `json:"cached"`
	Bytes     int64             `json:"bytes"`
	Error     string            `json:"error,omitempty"`
	CheckedAt time.Time         `json:"checkedAt,omitzero"`
	Detail    map[string]string `json:"detail,omitempty"`
}

// Report is the status of every dependency of a repository.
type Report struct {
	Repository string    `json:"repository"`
	Items      []Status  `json:"items"`
	CheckedAt  time.Time `json:"checkedAt,omitzero"`
	FetchedAt  time.Time `json:"fetchedAt,omitzero"`
}

// Errors.
var (
	ErrInvalid  = errors.New("invalid dependency")
	ErrNoRemote = errors.New("no suitable remote configured")
)

// Service resolves dependencies.
type Service struct {
	repos   *repo.Service
	remotes *remote.Manager
	files   *files.Store
	pypi    *pypi.Proxy
	jobs    *jobs.Store
	dir     string
}

// New creates the service; dir holds persisted reports.
func New(repos *repo.Service, remotes *remote.Manager, fs *files.Store, py *pypi.Proxy, js *jobs.Store, dir string) *Service {
	return &Service{repos: repos, remotes: remotes, files: fs, pypi: py, jobs: js, dir: dir}
}

func (s *Service) reportPath(m *repo.Meta) string {
	return filepath.Join(s.dir, string(m.Type)+"__"+m.Namespace+"__"+m.Name+".json")
}

func (s *Service) firstRemote(kind string) (remote.Config, bool) {
	for _, c := range s.remotes.Store().List() {
		if c.Kind() == kind && c.Enabled {
			return c, true
		}
	}
	return remote.Config{}, false
}

// Normalise fills defaults and validates a dependency list. urlAllowed
// gates URL dependencies (administrators only: the server fetches them).
func (s *Service) Normalise(deps []repo.Dependency, urlAllowed bool) ([]repo.Dependency, error) {
	out := make([]repo.Dependency, 0, len(deps))
	seen := map[string]bool{}
	for i := range deps {
		d := deps[i]
		d.Kind = strings.ToLower(strings.TrimSpace(d.Kind))
		d.Note = strings.TrimSpace(d.Note)
		switch d.Kind {
		case "hub":
			d.Repo = strings.Trim(strings.TrimSpace(d.Repo), "/")
			ns, name, ok := strings.Cut(d.Repo, "/")
			if !ok || repo.ValidateName(ns) != nil || repo.ValidateName(name) != nil {
				return nil, fmt.Errorf("%w: hub repository must be namespace/name", ErrInvalid)
			}
			if d.RepoType == "" {
				d.RepoType = string(repo.Model)
			}
			if d.RepoType != "model" && d.RepoType != "dataset" && d.RepoType != "space" {
				return nil, fmt.Errorf("%w: repoType must be model, dataset or space", ErrInvalid)
			}
			if d.Remote != "" {
				c, err := s.remotes.Store().Get(d.Remote)
				if err != nil || !c.IsHuggingFace() {
					return nil, fmt.Errorf("%w: %q is not a HuggingFace remote", ErrInvalid, d.Remote)
				}
			}
			d.URL, d.Collection, d.Path, d.Package, d.Version, d.Index = "", "", "", "", "", ""
		case "url":
			if !urlAllowed {
				return nil, fmt.Errorf("%w: only administrators can add URL dependencies", ErrInvalid)
			}
			u, err := url.Parse(strings.TrimSpace(d.URL))
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return nil, fmt.Errorf("%w: url must be absolute http(s)", ErrInvalid)
			}
			d.URL = u.String()
			if d.Collection == "" {
				d.Collection = "external"
			}
			if d.Path == "" {
				d.Path = path.Base(u.Path)
			}
			p, err := files.CleanPath(d.Path)
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
			}
			d.Path = p
			if _, err := files.CleanPath(d.Collection); err != nil || strings.Contains(d.Collection, "/") {
				return nil, fmt.Errorf("%w: invalid collection name", ErrInvalid)
			}
			d.Repo, d.RepoType, d.Remote, d.Package, d.Version, d.Index = "", "", "", "", "", ""
		case "pip":
			d.Package = pypi.Normalize(d.Package)
			if d.Package == "" {
				return nil, fmt.Errorf("%w: pip package name is required", ErrInvalid)
			}
			d.Version = strings.TrimPrefix(strings.TrimSpace(d.Version), "==")
			if d.Index != "" {
				c, err := s.remotes.Store().Get(d.Index)
				if err != nil || c.Kind() != remote.TypePyPI {
					return nil, fmt.Errorf("%w: %q is not a pypi remote", ErrInvalid, d.Index)
				}
			}
			d.Repo, d.RepoType, d.Remote, d.URL, d.Collection, d.Path = "", "", "", "", "", ""
		default:
			return nil, fmt.Errorf("%w: kind must be hub, url or pip", ErrInvalid)
		}
		if seen[d.Key()] {
			continue
		}
		seen[d.Key()] = true
		out = append(out, d)
	}
	return out, nil
}

// Status reports the cached state of every dependency without contacting
// upstreams; the last fetch report supplies errors and timestamps.
func (s *Service) Status(ctx context.Context, m *repo.Meta) Report {
	last := s.loadReport(m)
	lastByKey := map[string]Status{}
	for _, it := range last.Items {
		lastByKey[it.Key] = it
	}
	rep := Report{Repository: m.ID, Items: []Status{}, CheckedAt: time.Now().UTC(), FetchedAt: last.FetchedAt}
	for _, d := range m.Dependencies {
		st := s.statusOf(ctx, d)
		if prev, ok := lastByKey[d.Key()]; ok && st.Error == "" && prev.Error != "" {
			st.Error = prev.Error
			if st.State == StateMissing {
				st.State = StateError
			}
		}
		st.CheckedAt = rep.CheckedAt
		rep.Items = append(rep.Items, st)
	}
	return rep
}

func (s *Service) statusOf(ctx context.Context, d repo.Dependency) Status {
	st := Status{Key: d.Key(), Kind: d.Kind, State: StateMissing, Detail: map[string]string{}}
	switch d.Kind {
	case "hub":
		ns, name, _ := strings.Cut(d.Repo, "/")
		cfg, ok := s.hubRemote(d.Remote)
		if !ok {
			st.State, st.Error = StateError, ErrNoRemote.Error()
			return st
		}
		st.Detail["remote"] = cfg.Name
		st.Detail["endpoint"] = "/remotes/" + cfg.Name
		hit, ok := s.remotes.FindCached(repo.Type(d.RepoType), ns, name)
		if !ok || hit.Remote.Name != cfg.Name {
			return st
		}
		st.Files = len(hit.Meta.UpstreamFiles)
		cached, _ := hit.Cache.Files(repo.Type(d.RepoType), ns, name)
		st.Cached = len(cached)
		for _, f := range cached {
			st.Bytes += f.Size
		}
		st.Detail["upstreamSha"] = hit.Meta.UpstreamSha
		switch {
		case st.Files > 0 && st.Cached >= st.Files:
			st.State = StateCached
		case st.Cached > 0:
			st.State = StatePartial
		}
	case "url":
		st.Files = 1
		st.Detail["servedAt"] = "/files/" + d.Collection + "/" + d.Path
		st.Detail["cacheKey"] = files.CacheKey(d.URL)
		if e, ok := s.files.Get(d.Collection, d.Path); ok {
			st.Cached, st.Bytes, st.State = 1, e.Size, StateCached
			st.Detail["fetchedAt"] = e.FetchedAt.Format(time.RFC3339)
			if e.URL != d.URL {
				st.Detail["note"] = "cached from a different URL: " + e.URL
			}
		}
	case "pip":
		cfg, ok := s.pypiRemote(d.Index)
		if !ok {
			st.State, st.Error = StateError, ErrNoRemote.Error()
			return st
		}
		st.Detail["remote"] = cfg.Name
		st.Detail["index"] = "/pypi/" + cfg.Name + "/simple/"
		cached := s.pypi.CachedFiles(cfg.Name, d.Package)
		for _, f := range cached {
			if d.Version == "" || strings.EqualFold(pypi.VersionOf(f.Filename), d.Version) {
				st.Cached++
				st.Bytes += f.Size
			}
		}
		st.Files = st.Cached
		if st.Cached > 0 {
			st.State = StateCached
		}
	}
	return st
}

func (s *Service) hubRemote(name string) (remote.Config, bool) {
	if name != "" {
		c, err := s.remotes.Store().Get(name)
		return c, err == nil
	}
	return s.firstRemote(remote.TypeHuggingFace)
}

func (s *Service) pypiRemote(name string) (remote.Config, bool) {
	if name != "" {
		c, err := s.remotes.Store().Get(name)
		return c, err == nil
	}
	return s.firstRemote(remote.TypePyPI)
}

func (s *Service) loadReport(m *repo.Meta) Report {
	var r Report
	if data, err := os.ReadFile(s.reportPath(m)); err == nil {
		_ = json.Unmarshal(data, &r)
	}
	return r
}

func (s *Service) saveReport(m *repo.Meta, r Report) {
	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		return
	}
	data, _ := json.MarshalIndent(r, "", "  ")
	tmp := s.reportPath(m) + ".tmp"
	if os.WriteFile(tmp, data, 0o644) == nil {
		_ = os.Rename(tmp, s.reportPath(m))
	}
}

// Fetch starts a background job that caches every dependency of m.
func (s *Service) Fetch(m *repo.Meta) (*jobs.Job, error) {
	if len(m.Dependencies) == 0 {
		return nil, fmt.Errorf("%w: repository has no dependencies", ErrInvalid)
	}
	target := string(m.Type) + "/" + m.ID
	deps := append([]repo.Dependency{}, m.Dependencies...)
	meta := *m
	return s.jobs.Start("dependencies", target, "Fetch dependencies of "+m.ID, map[string]int{"dependencies": len(deps)}, func(ctx context.Context, update func(func(*jobs.Job))) error {
		return s.run(ctx, &meta, deps, update)
	})
}

func (s *Service) run(ctx context.Context, m *repo.Meta, deps []repo.Dependency, update func(func(*jobs.Job))) error {
	rep := Report{Repository: m.ID, Items: []Status{}, CheckedAt: time.Now().UTC(), FetchedAt: time.Now().UTC()}
	update(func(j *jobs.Job) { j.Total = len(deps) })
	failed := 0
	var bytes int64
	for i, d := range deps {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		update(func(j *jobs.Job) { j.Done = i; j.Phase = "fetching " + d.Key() })
		st := s.fetchOne(ctx, d, func(done, total int, b int64) {
			update(func(j *jobs.Job) {
				j.Phase = fmt.Sprintf("fetching %s (%d/%d)", d.Key(), done, total)
				j.Bytes = bytes + b
			})
		})
		st.CheckedAt = time.Now().UTC()
		bytes += st.Bytes
		if st.Error != "" {
			failed++
			update(func(j *jobs.Job) { j.Errors = append(j.Errors, d.Key()+": "+st.Error) })
		}
		rep.Items = append(rep.Items, st)
		s.saveReport(m, rep)
	}
	update(func(j *jobs.Job) { j.Done = len(deps); j.Bytes = bytes; j.Result = rep })
	if failed > 0 {
		return fmt.Errorf("%d of %d dependencies could not be fetched", failed, len(deps))
	}
	return nil
}

func (s *Service) fetchOne(ctx context.Context, d repo.Dependency, progress func(done, total int, bytes int64)) Status {
	st := Status{Key: d.Key(), Kind: d.Kind, Detail: map[string]string{}}
	switch d.Kind {
	case "hub":
		ns, name, _ := strings.Cut(d.Repo, "/")
		cfg, ok := s.hubRemote(d.Remote)
		if !ok {
			st.State, st.Error = StateError, ErrNoRemote.Error()
			return st
		}
		st.Detail["remote"] = cfg.Name
		hit, err := s.remotes.Lookup(ctx, cfg.Name, repo.Type(d.RepoType), ns, name)
		if err != nil {
			st.State, st.Error = StateError, err.Error()
			return st
		}
		st.Files = len(hit.Meta.UpstreamFiles)
		st.Detail["upstreamSha"] = hit.Meta.UpstreamSha
		var errs []string
		for i, f := range hit.Meta.UpstreamFiles {
			progress(i, st.Files, st.Bytes)
			n, err := s.remotes.Prefetch(ctx, hit, f.Path)
			if err != nil {
				if len(errs) < 5 {
					errs = append(errs, f.Path+": "+err.Error())
				}
				continue
			}
			st.Cached++
			st.Bytes += f.Size
			_ = n
		}
		switch {
		case st.Cached == st.Files:
			st.State = StateCached
		case st.Cached > 0:
			st.State = StatePartial
		default:
			st.State = StateMissing
		}
		if len(errs) > 0 {
			st.Error = strings.Join(errs, "; ")
			if st.State == StateMissing {
				st.State = StateError
			}
		}
	case "url":
		st.Files = 1
		st.Detail["servedAt"] = "/files/" + d.Collection + "/" + d.Path
		st.Detail["cacheKey"] = files.CacheKey(d.URL)
		e, _, err := s.files.Fetch(ctx, d.Collection, d.Path, d.URL)
		if err != nil {
			st.State, st.Error = StateError, err.Error()
			return st
		}
		st.Cached, st.Bytes, st.State = 1, e.Size, StateCached
	case "pip":
		cfg, ok := s.pypiRemote(d.Index)
		if !ok {
			st.State, st.Error = StateError, ErrNoRemote.Error()
			return st
		}
		st.Detail["remote"] = cfg.Name
		st.Detail["index"] = "/pypi/" + cfg.Name + "/simple/"
		n, b, errs, err := s.pypi.FetchVersion(ctx, cfg, d.Package, d.Version, func(done, total int) { progress(done, total, st.Bytes) })
		if err != nil {
			st.State, st.Error = StateError, err.Error()
			return st
		}
		st.Files, st.Cached, st.Bytes = n+len(errs), n, b
		st.State = StateCached
		if len(errs) > 0 {
			st.State = StatePartial
			st.Error = strings.Join(errs, "; ")
		}
	}
	return st
}

// Preset is a ready-made dependency list for a model family.
type Preset struct {
	ID           string            `json:"id"`
	Name         string            `json:"name"`
	Description  string            `json:"description"`
	MatchesModel []string          `json:"matchesModelTypes"`
	Dependencies []repo.Dependency `json:"dependencies"`
}

// Presets returns the built-in dependency presets.
func Presets() []Preset {
	return []Preset{{
		ID:           "gpt-oss",
		Name:         "OpenAI gpt-oss",
		Description:  "Kernels that transformers fetches from the Hub for gpt-oss (MXFP4 Triton kernels, flash attention, MegaBlocks MoE, Liger RMSNorm, rotary), the tiktoken o200k encoding used by the harmony response format, and the Python packages the model card installs.",
		MatchesModel: []string{"gpt_oss"},
		Dependencies: []repo.Dependency{
			{Kind: "hub", Repo: "kernels-community/gpt-oss-triton-kernels", RepoType: "model", Note: "MXFP4 MoE kernels (transformers integrations/mxfp4)"},
			{Kind: "hub", Repo: "kernels-community/vllm-flash-attn3", RepoType: "model", Note: "flash attention 3 on CUDA"},
			{Kind: "hub", Repo: "kernels-community/megablocks", RepoType: "model", Note: "MegaBlocks MoE MLP"},
			{Kind: "hub", Repo: "kernels-community/liger-kernels", RepoType: "model", Note: "RMSNorm"},
			{Kind: "hub", Repo: "kernels-community/rotary", RepoType: "model", Note: "rotary position embedding"},
			{Kind: "hub", Repo: "kernels-community/metal-flash-sdpa", RepoType: "model", Note: "attention on Apple silicon (optional)"},
			{Kind: "hub", Repo: "kernels-community/aiter-flash-attn", RepoType: "model", Note: "attention on ROCm (optional)"},
			{Kind: "url", URL: "https://openaipublic.blob.core.windows.net/encodings/o200k_base.tiktoken", Collection: "tiktoken", Path: "o200k_base.tiktoken", Note: "tiktoken encoding for openai-harmony (o200k_harmony builds on it)"},
			{Kind: "url", URL: "https://openaipublic.blob.core.windows.net/encodings/cl100k_base.tiktoken", Collection: "tiktoken", Path: "cl100k_base.tiktoken", Note: "tiktoken encoding used by many OpenAI-style tokenizers (optional)"},
			{Kind: "pip", Package: "kernels", Note: "loads the Hub kernels above"},
			{Kind: "pip", Package: "openai-harmony", Note: "harmony response format"},
			{Kind: "pip", Package: "triton", Note: "required by the MXFP4 kernels"},
			{Kind: "pip", Package: "transformers", Note: "4.55 or newer"},
		},
	}}
}

// Suggest returns presets whose model types match the repository's config.json.
func Suggest(configJSON []byte) []Preset {
	var cfg struct {
		ModelType string `json:"model_type"`
	}
	if json.Unmarshal(configJSON, &cfg) != nil || cfg.ModelType == "" {
		return nil
	}
	var out []Preset
	for _, p := range Presets() {
		for _, t := range p.MatchesModel {
			if strings.EqualFold(t, cfg.ModelType) {
				out = append(out, p)
			}
		}
	}
	return out
}
