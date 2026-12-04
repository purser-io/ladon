// Package depsapi serves model dependencies, the external file mirror,
// the PyPI proxy, server-side imports and background jobs.
package depsapi

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gorilla/mux"
	"ladon/internal/api"
	"ladon/internal/audit"
	"ladon/internal/deps"
	"ladon/internal/files"
	"ladon/internal/jobs"
	"ladon/internal/mirror"
	"ladon/internal/pypi"
	"ladon/internal/remote"
	"ladon/internal/repo"
	"ladon/internal/security"
)

// Handlers implements the routes.
type Handlers struct {
	repos    *repo.Service
	remotes  *remote.Manager
	deps     *deps.Service
	files    *files.Store
	pypi     *pypi.Proxy
	mirror   *mirror.Service
	jobs     *jobs.Store
	security *security.Manager
	audit    audit.Logger
}

// New creates the handlers.
func New(repos *repo.Service, remotes *remote.Manager, d *deps.Service, fs *files.Store, py *pypi.Proxy, mr *mirror.Service, js *jobs.Store, sec *security.Manager, aud audit.Logger) *Handlers {
	return &Handlers{repos: repos, remotes: remotes, deps: d, files: fs, pypi: py, mirror: mr, jobs: js, security: sec, audit: aud}
}

// RegisterRootRoutes mounts the public file mirror and PyPI proxy.
func (h *Handlers) RegisterRootRoutes(r *mux.Router) {
	r.HandleFunc("/files/{collection}/{path:.*}", h.ServeFile).Methods(http.MethodGet, http.MethodHead)
	r.HandleFunc("/pypi/{remote}/simple", h.PyPIRoot).Methods(http.MethodGet)
	r.HandleFunc("/pypi/{remote}/simple/", h.PyPIRoot).Methods(http.MethodGet)
	r.HandleFunc("/pypi/{remote}/simple/{project}", h.PyPIProject).Methods(http.MethodGet)
	r.HandleFunc("/pypi/{remote}/simple/{project}/", h.PyPIProject).Methods(http.MethodGet)
	r.HandleFunc("/pypi/{remote}/files/{project}/{filename}", h.PyPIFile).Methods(http.MethodGet, http.MethodHead)
}

// RegisterAPIRoutes mounts the management routes (under /api and /v1).
func (h *Handlers) RegisterAPIRoutes(r *mux.Router) {
	sec := h.security
	r.HandleFunc("/repositories/{namespace}/{name}/dependencies", sec.RequireUser(h.GetDependencies)).Methods(http.MethodGet)
	r.HandleFunc("/repositories/{namespace}/{name}/dependencies", sec.Require(security.ScopeWrite, h.PutDependencies)).Methods(http.MethodPut)
	r.HandleFunc("/repositories/{namespace}/{name}/dependencies/fetch", sec.Require(security.ScopeWrite, h.FetchDependencies)).Methods(http.MethodPost)
	r.HandleFunc("/dependencies/presets", sec.RequireUser(h.Presets)).Methods(http.MethodGet)
	r.HandleFunc("/repositories/import", sec.Require(security.ScopeWrite, h.Import)).Methods(http.MethodPost)
	r.HandleFunc("/jobs", sec.RequireUser(h.ListJobs)).Methods(http.MethodGet)
	r.HandleFunc("/jobs/{id}", sec.RequireUser(h.GetJob)).Methods(http.MethodGet)
	r.HandleFunc("/jobs/{id}", sec.Require(security.ScopeWrite, h.CancelJob)).Methods(http.MethodDelete)
	r.HandleFunc("/files", sec.RequireAdmin(h.ListFiles)).Methods(http.MethodGet)
	r.HandleFunc("/files/{collection}", sec.RequireAdmin(h.AddFile)).Methods(http.MethodPost)
	r.HandleFunc("/files/{collection}/{path:.*}", sec.RequireAdmin(h.RemoveFile)).Methods(http.MethodDelete)
}

func (h *Handlers) logEvent(r *http.Request, action, resource string, success bool, details string) {
	if h.audit == nil {
		return
	}
	e := audit.FromRequest(r, action, resource, success)
	e.Details = details
	if u := security.UserFromContext(r.Context()); u != nil {
		e.UserID, e.Username = u.ID, u.Username
	}
	_ = h.audit.Log(r.Context(), e)
}

// findRepo resolves a hosted repository across types (?type= narrows).
func (h *Handlers) findRepo(r *http.Request) (*repo.Meta, error) {
	vars := mux.Vars(r)
	if raw := r.URL.Query().Get("type"); raw != "" {
		t, err := repo.ParseType(raw)
		if err != nil {
			return nil, err
		}
		return h.repos.Get(t, vars["namespace"], vars["name"])
	}
	for _, t := range repo.AllTypes {
		if m, err := h.repos.Get(t, vars["namespace"], vars["name"]); err == nil {
			return m, nil
		}
	}
	return nil, repo.ErrNotFound
}

func (h *Handlers) canRead(r *http.Request, m *repo.Meta) bool {
	u := security.UserFromContext(r.Context())
	if u != nil && u.IsAdmin && !u.Disabled {
		return true
	}
	if !m.Private {
		return h.security.Authorize(r.Context(), u, security.ScopeRead)
	}
	if u == nil || !h.security.Authorize(r.Context(), u, security.ScopeRead) {
		return false
	}
	return len(m.Groups) == 0 || u.InAnyGroup(m.Groups)
}

func (h *Handlers) canWrite(r *http.Request, m *repo.Meta) bool {
	u := security.UserFromContext(r.Context())
	if u != nil && u.IsAdmin && !u.Disabled {
		return true
	}
	if u == nil || !h.security.Authorize(r.Context(), u, security.ScopeWrite) {
		return false
	}
	return len(m.Groups) == 0 || u.InAnyGroup(m.Groups)
}

func isAdmin(r *http.Request) bool {
	u := security.UserFromContext(r.Context())
	return u != nil && u.IsAdmin && !u.Disabled
}

// GetDependencies serves GET /repositories/{ns}/{name}/dependencies: the
// list, its cached status, suggested presets and any running job.
func (h *Handlers) GetDependencies(w http.ResponseWriter, r *http.Request) {
	m, err := h.findRepo(r)
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	if !h.canRead(r, m) {
		api.SendError(w, "insufficient permissions", http.StatusForbidden)
		return
	}
	rep := h.deps.Status(r.Context(), m)
	out := map[string]interface{}{"dependencies": m.Dependencies, "status": rep, "suggestions": []deps.Preset{}}
	if m.Dependencies == nil {
		out["dependencies"] = []repo.Dependency{}
	}
	if f, _, _, err := h.repos.Open(r.Context(), m.Type, m.Namespace, m.Name, "", "config.json"); err == nil {
		data, _ := io.ReadAll(io.LimitReader(f, 1<<20))
		f.Close()
		if s := deps.Suggest(data); len(s) > 0 {
			out["suggestions"] = s
		}
	}
	if j, ok := h.jobs.Running("dependencies", string(m.Type)+"/"+m.ID); ok {
		out["job"] = j
	}
	api.SendJSON(w, out, http.StatusOK)
}

// PutDependencies serves PUT /repositories/{ns}/{name}/dependencies.
func (h *Handlers) PutDependencies(w http.ResponseWriter, r *http.Request) {
	m, err := h.findRepo(r)
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	if !h.canWrite(r, m) {
		api.SendError(w, "insufficient permissions", http.StatusForbidden)
		return
	}
	var body struct {
		Dependencies []repo.Dependency `json:"dependencies"`
		Preset       string            `json:"preset"`
	}
	if err := api.DecodeJSON(r, &body); err != nil {
		api.SendError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	list := body.Dependencies
	if body.Preset != "" {
		found := false
		for _, p := range deps.Presets() {
			if p.ID == body.Preset {
				list = append(append([]repo.Dependency{}, m.Dependencies...), p.Dependencies...)
				found = true
			}
		}
		if !found {
			api.SendError(w, "unknown preset", http.StatusBadRequest)
			return
		}
	}
	// URL dependencies make the server fetch arbitrary addresses: admin only,
	// but keeping ones that already exist is fine for any writer.
	urlAllowed := isAdmin(r)
	if !urlAllowed {
		existing := map[string]bool{}
		for _, d := range m.Dependencies {
			if d.Kind == "url" {
				existing[d.URL] = true
			}
		}
		for _, d := range list {
			if d.Kind == "url" && !existing[strings.TrimSpace(d.URL)] {
				api.SendError(w, "only administrators can add URL dependencies", http.StatusForbidden)
				return
			}
		}
		urlAllowed = true
	}
	norm, err := h.deps.Normalise(list, urlAllowed)
	if err != nil {
		api.SendError(w, err.Error(), http.StatusBadRequest)
		return
	}
	saved, err := h.repos.SetDependencies(m.Type, m.Namespace, m.Name, norm)
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	h.logEvent(r, "repo.dependencies", m.ID, true, strings.Join(keys(norm), ", "))
	api.SendJSON(w, map[string]interface{}{"dependencies": saved.Dependencies, "status": h.deps.Status(r.Context(), saved)}, http.StatusOK)
}

func keys(list []repo.Dependency) []string {
	out := make([]string, 0, len(list))
	for _, d := range list {
		out = append(out, d.Key())
	}
	return out
}

// FetchDependencies serves POST /repositories/{ns}/{name}/dependencies/fetch.
func (h *Handlers) FetchDependencies(w http.ResponseWriter, r *http.Request) {
	m, err := h.findRepo(r)
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	if !h.canWrite(r, m) {
		api.SendError(w, "insufficient permissions", http.StatusForbidden)
		return
	}
	job, err := h.deps.Fetch(m)
	if err != nil {
		switch {
		case errors.Is(err, jobs.ErrBusy):
			api.SendError(w, err.Error(), http.StatusConflict)
		default:
			api.SendError(w, err.Error(), http.StatusBadRequest)
		}
		return
	}
	h.logEvent(r, "repo.dependencies.fetch", m.ID, true, job.ID)
	api.SendJSON(w, job, http.StatusAccepted)
}

// Presets serves GET /dependencies/presets.
func (h *Handlers) Presets(w http.ResponseWriter, r *http.Request) {
	api.SendJSON(w, map[string]interface{}{"items": deps.Presets()}, http.StatusOK)
}

// Import serves POST /repositories/import.
func (h *Handlers) Import(w http.ResponseWriter, r *http.Request) {
	var p mirror.Params
	if err := api.DecodeJSON(r, &p); err != nil {
		api.SendError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	u := security.UserFromContext(r.Context())
	if p.TargetNamespace == "" && u != nil {
		p.TargetNamespace = u.Username
	}
	if !isAdmin(r) && u != nil && p.TargetNamespace != u.Username {
		// Non-admins import into their own namespace only.
		p.TargetNamespace = u.Username
	}
	job, err := h.mirror.Start(p)
	if err != nil {
		switch {
		case errors.Is(err, mirror.ErrExists), errors.Is(err, jobs.ErrBusy):
			api.SendError(w, err.Error(), http.StatusConflict)
		case errors.Is(err, mirror.ErrInvalid), errors.Is(err, mirror.ErrNoRemote), errors.Is(err, mirror.ErrNoSpace), errors.Is(err, remote.ErrNotFound):
			api.SendError(w, err.Error(), http.StatusBadRequest)
		default:
			api.SendError(w, err.Error(), http.StatusInternalServerError)
		}
		return
	}
	h.logEvent(r, "repo.import", p.Source, true, job.Target)
	api.SendJSON(w, job, http.StatusAccepted)
}

// ListJobs serves GET /jobs?kind=&target=.
func (h *Handlers) ListJobs(w http.ResponseWriter, r *http.Request) {
	list := h.jobs.List(r.URL.Query().Get("kind"), r.URL.Query().Get("target"))
	if list == nil {
		list = []jobs.Job{}
	}
	api.SendJSON(w, map[string]interface{}{"items": list}, http.StatusOK)
}

// GetJob serves GET /jobs/{id}; ?wait=true long-polls up to 10 seconds.
func (h *Handlers) GetJob(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	j, ok := h.jobs.Get(id)
	if !ok {
		api.SendError(w, "job not found", http.StatusNotFound)
		return
	}
	if r.URL.Query().Get("wait") == "true" && j.Status == jobs.Running {
		for i := 0; i < 20 && j.Status == jobs.Running; i++ {
			select {
			case <-r.Context().Done():
				return
			case <-timeAfter(500):
			}
			j, _ = h.jobs.Get(id)
		}
	}
	api.SendJSON(w, j, http.StatusOK)
}

// CancelJob serves DELETE /jobs/{id}.
func (h *Handlers) CancelJob(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	if err := h.jobs.Cancel(id); err != nil {
		api.SendError(w, err.Error(), http.StatusConflict)
		return
	}
	h.logEvent(r, "job.cancel", id, true, "")
	api.SendJSON(w, map[string]string{"message": "cancellation requested"}, http.StatusAccepted)
}

// ServeFile serves GET /files/{collection}/{path}.
func (h *Handlers) ServeFile(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	if !h.security.Authorize(r.Context(), security.UserFromContext(r.Context()), security.ScopeRead) {
		api.SendError(w, "authentication required", http.StatusUnauthorized)
		return
	}
	if err := h.files.Serve(r.Context(), w, r, vars["collection"], vars["path"]); err != nil {
		api.SendError(w, "file not found", http.StatusNotFound)
	}
}

// ListFiles serves GET /files (admin): every collection and its entries.
func (h *Handlers) ListFiles(w http.ResponseWriter, r *http.Request) {
	out := map[string][]files.Entry{}
	for _, c := range h.files.Collections() {
		list, _ := h.files.List(c)
		if list == nil {
			list = []files.Entry{}
		}
		out[c] = list
	}
	api.SendJSON(w, map[string]interface{}{"collections": out}, http.StatusOK)
}

// AddFile serves POST /files/{collection} {path, url}: fetch now.
func (h *Handlers) AddFile(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Path string `json:"path"`
		URL  string `json:"url"`
	}
	if err := api.DecodeJSON(r, &body); err != nil {
		api.SendError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	e, _, err := h.files.Fetch(r.Context(), mux.Vars(r)["collection"], body.Path, body.URL)
	if err != nil {
		switch {
		case errors.Is(err, files.ErrInvalidName), errors.Is(err, files.ErrInvalidURL):
			api.SendError(w, err.Error(), http.StatusBadRequest)
		default:
			api.SendError(w, err.Error(), http.StatusBadGateway)
		}
		return
	}
	h.logEvent(r, "files.fetch", mux.Vars(r)["collection"]+"/"+e.Path, true, e.URL)
	api.SendJSON(w, e, http.StatusOK)
}

// RemoveFile serves DELETE /files/{collection}/{path}.
func (h *Handlers) RemoveFile(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	if err := h.files.Remove(vars["collection"], vars["path"]); err != nil {
		if errors.Is(err, files.ErrNotFound) {
			api.SendError(w, err.Error(), http.StatusNotFound)
			return
		}
		api.SendError(w, err.Error(), http.StatusBadRequest)
		return
	}
	h.logEvent(r, "files.remove", vars["collection"]+"/"+vars["path"], true, "")
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handlers) pypiRemote(w http.ResponseWriter, r *http.Request) (remote.Config, bool) {
	cfg, err := h.remotes.Store().Get(mux.Vars(r)["remote"])
	if err != nil || cfg.Kind() != remote.TypePyPI {
		api.SendError(w, "no such pypi remote", http.StatusNotFound)
		return remote.Config{}, false
	}
	if !cfg.Enabled {
		api.SendError(w, "remote is disabled", http.StatusServiceUnavailable)
		return remote.Config{}, false
	}
	if !h.security.Authorize(r.Context(), security.UserFromContext(r.Context()), security.ScopeRead) {
		api.SendError(w, "authentication required", http.StatusUnauthorized)
		return remote.Config{}, false
	}
	return cfg, true
}

// PyPIRoot serves /pypi/{remote}/simple/.
func (h *Handlers) PyPIRoot(w http.ResponseWriter, r *http.Request) {
	cfg, ok := h.pypiRemote(w, r)
	if !ok {
		return
	}
	h.pypi.ServeRoot(w, r, cfg, "/pypi/"+cfg.Name)
}

// PyPIProject serves /pypi/{remote}/simple/{project}/.
func (h *Handlers) PyPIProject(w http.ResponseWriter, r *http.Request) {
	cfg, ok := h.pypiRemote(w, r)
	if !ok {
		return
	}
	project := mux.Vars(r)["project"]
	if pypi.Normalize(project) != project {
		http.Redirect(w, r, "/pypi/"+cfg.Name+"/simple/"+pypi.Normalize(project)+"/", http.StatusMovedPermanently)
		return
	}
	if err := h.pypi.ServeProject(r.Context(), w, r, cfg, project, "/pypi/"+cfg.Name); err != nil {
		sendPyPIError(w, err)
	}
}

// PyPIFile serves /pypi/{remote}/files/{project}/{filename}.
func (h *Handlers) PyPIFile(w http.ResponseWriter, r *http.Request) {
	cfg, ok := h.pypiRemote(w, r)
	if !ok {
		return
	}
	vars := mux.Vars(r)
	if err := h.pypi.ServeFile(r.Context(), w, r, cfg, vars["project"], vars["filename"]); err != nil {
		sendPyPIError(w, err)
	}
}

func sendPyPIError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, pypi.ErrNotFound):
		api.SendError(w, "not found", http.StatusNotFound)
	case errors.Is(err, pypi.ErrBlocked):
		status := http.StatusForbidden
		var be *pypi.BlockedError
		if errors.As(err, &be) && be.Pending {
			status = http.StatusServiceUnavailable
			w.Header().Set("Retry-After", "60")
		}
		w.Header().Set("X-Ladon-Blocked", "vulnerability-policy")
		api.SendError(w, err.Error(), status)
	case errors.Is(err, pypi.ErrUpstream):
		api.SendError(w, err.Error(), http.StatusBadGateway)
	default:
		api.SendError(w, err.Error(), http.StatusInternalServerError)
	}
}

func timeAfter(ms int) <-chan time.Time { return time.After(time.Duration(ms) * time.Millisecond) }
