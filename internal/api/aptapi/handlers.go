// Package aptapi serves hosted and proxied APT repositories under /apt and
// their administration under /api/apt.
package aptapi

import (
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path"
	"strings"

	"github.com/gorilla/mux"
	"ladon/internal/api"
	"ladon/internal/apt"
	"ladon/internal/audit"
	"ladon/internal/metrics"
	"ladon/internal/remote"
	"ladon/internal/security"
)

// Handlers glues the apt service and proxy to HTTP.
type Handlers struct {
	svc     *apt.Service
	proxy   *apt.Proxy
	remotes *remote.Store
	// syncStatus returns sync progress for a remote (set by the server).
	syncStatus func(name string) interface{}
	security   *security.Manager
	audit      audit.Logger
	metrics    *metrics.Metrics
}

// New creates the handlers.
// SetSyncStatus provides a remote's last or running sync (shown for mirrors).
func (h *Handlers) SetSyncStatus(fn func(name string) interface{}) { h.syncStatus = fn }

func New(svc *apt.Service, proxy *apt.Proxy, remotes *remote.Store, sec *security.Manager, aud audit.Logger, m *metrics.Metrics) *Handlers {
	return &Handlers{svc: svc, proxy: proxy, remotes: remotes, security: sec, audit: aud, metrics: m}
}

// RegisterRoutes mounts the client-facing routes at /apt.
func (h *Handlers) RegisterRoutes(root *mux.Router) {
	sec := h.security
	root.HandleFunc("/apt/public.key", h.PublicKey).Methods(http.MethodGet)
	root.HandleFunc("/apt/{name}/public.key", h.PublicKey).Methods(http.MethodGet)
	root.HandleFunc("/apt/{name}/upload/{filename}", sec.Require(security.ScopeWrite, h.Upload)).Methods(http.MethodPut, http.MethodPost)
	root.HandleFunc("/apt/{name}/{path:.*}", h.Serve).Methods(http.MethodGet, http.MethodHead)
}

// RegisterAdminRoutes mounts management routes (under /api and /v1).
func (h *Handlers) RegisterAdminRoutes(r *mux.Router) {
	sec := h.security
	r.HandleFunc("/apt/key", h.KeyInfo).Methods(http.MethodGet)
	r.HandleFunc("/apt/repos", h.List).Methods(http.MethodGet)
	r.HandleFunc("/apt/repos", sec.RequireAdmin(h.Create)).Methods(http.MethodPost)
	r.HandleFunc("/apt/repos/{name}", h.Get).Methods(http.MethodGet)
	r.HandleFunc("/apt/repos/{name}", sec.RequireAdmin(h.Update)).Methods(http.MethodPut, http.MethodPatch)
	r.HandleFunc("/apt/repos/{name}", sec.RequireAdmin(h.Delete)).Methods(http.MethodDelete)
	r.HandleFunc("/apt/repos/{name}/packages", sec.Require(security.ScopeWrite, h.Upload)).Methods(http.MethodPost)
	r.HandleFunc("/apt/repos/{name}/packages/{distribution}/{component}/{architecture}/{package}/{version}", sec.Require(security.ScopeDelete, h.RemovePackage)).Methods(http.MethodDelete)
}

// NameTaken reports whether a hosted repository or APT remote uses name.
func (h *Handlers) NameTaken(name string) bool {
	if h.svc.Exists(name) {
		return true
	}
	if cfg, err := h.remotes.Get(name); err == nil && cfg.Kind() == remote.TypeAPT {
		return true
	}
	return false
}

func (h *Handlers) logEvent(r *http.Request, action, resource string, success bool, details string) {
	if h.audit == nil {
		return
	}
	e := audit.FromRequest(r, action, resource, success)
	e.Details = details
	if u := security.UserFromContext(r.Context()); u != nil {
		e.UserID, e.Username = u.ID, u.Username
	} else {
		e.Username = "anonymous"
	}
	_ = h.audit.Log(r.Context(), e)
}

func sendErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, apt.ErrNotFound), errors.Is(err, apt.ErrPkgNotFound):
		api.SendError(w, err.Error(), http.StatusNotFound)
	case errors.Is(err, apt.ErrExists):
		api.SendError(w, err.Error(), http.StatusConflict)
	case errors.Is(err, apt.ErrInvalidName), errors.Is(err, apt.ErrInvalidPath), errors.Is(err, apt.ErrNotDeb):
		api.SendError(w, err.Error(), http.StatusBadRequest)
	case errors.Is(err, apt.ErrBlocked):
		// 403 for a refusal; 503 while there is no verdict yet, so that
		// clients retry instead of treating the package as forbidden.
		status := http.StatusForbidden
		var be *apt.BlockedError
		if errors.As(err, &be) && be.Pending {
			status = http.StatusServiceUnavailable
			w.Header().Set("Retry-After", "60")
		}
		w.Header().Set("X-Ladon-Blocked", "vulnerability-policy")
		api.SendError(w, err.Error(), status)
	case errors.Is(err, apt.ErrUpstream):
		api.SendError(w, err.Error(), http.StatusBadGateway)
	default:
		if strings.Contains(err.Error(), "invalid .deb") {
			api.SendError(w, err.Error(), http.StatusBadRequest)
			return
		}
		api.SendRepoError(w, err)
	}
}

func (h *Handlers) requireRead(w http.ResponseWriter, r *http.Request, private bool) bool {
	u := security.UserFromContext(r.Context())
	if private && u == nil {
		w.Header().Set("WWW-Authenticate", `Basic realm="apt"`)
		api.SendError(w, "authentication required", http.StatusUnauthorized)
		return false
	}
	if h.security.Authorize(r.Context(), u, security.ScopeRead) {
		return true
	}
	if u == nil {
		w.Header().Set("WWW-Authenticate", `Basic realm="apt"`)
		api.SendError(w, "authentication required", http.StatusUnauthorized)
	} else {
		api.SendError(w, "insufficient permissions", http.StatusForbidden)
	}
	return false
}

// PublicKey serves the armored signing key.
func (h *Handlers) PublicKey(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/pgp-keys")
	w.Header().Set("Content-Disposition", `inline; filename="ladon-apt.asc"`)
	io.WriteString(w, h.svc.Signer().PublicKey())
}

// KeyInfo serves fingerprint and key as JSON.
func (h *Handlers) KeyInfo(w http.ResponseWriter, r *http.Request) {
	api.SendJSON(w, map[string]string{"fingerprint": h.svc.Signer().Fingerprint(), "publicKey": h.svc.Signer().PublicKey()}, http.StatusOK)
}

// Serve answers apt client requests for hosted repositories and remotes.
func (h *Handlers) Serve(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	name, rel := vars["name"], vars["path"]
	if repo, err := h.svc.Get(name); err == nil {
		if !h.requireRead(w, r, repo.Private) {
			return
		}
		if strings.HasPrefix(rel, "pool/") {
			pkg, err := h.svc.PackageByFilename(name, rel)
			if err != nil {
				api.SendError(w, "not found", http.StatusNotFound)
				return
			}
			f, err := h.svc.Blobs().Open(r.Context(), pkg.SHA256)
			if err != nil {
				api.SendRepoError(w, err)
				return
			}
			defer f.Close()
			w.Header().Set("Content-Type", "application/vnd.debian.binary-package")
			w.Header().Set("ETag", `"`+pkg.SHA256+`"`)
			http.ServeContent(w, r, pkg.Name+".deb", pkg.UploadedAt, f)
			if r.Method == http.MethodGet && h.metrics != nil {
				h.metrics.RecordRepoOperation("download", "apt")
				h.metrics.AddDownloadBytes(pkg.Size)
			}
			return
		}
		p, err := h.svc.FilePath(name, rel)
		if err != nil {
			sendErr(w, err)
			return
		}
		st, err := os.Stat(p)
		if err != nil || st.IsDir() {
			api.SendError(w, "not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", contentType(rel))
		http.ServeFile(w, r, p)
		return
	}
	cfg, err := h.remotes.Get(name)
	if err != nil || cfg.Kind() != remote.TypeAPT {
		api.SendError(w, "apt repository not found", http.StatusNotFound)
		return
	}
	if !cfg.Enabled {
		api.SendError(w, "remote is disabled", http.StatusServiceUnavailable)
		return
	}
	if !h.requireRead(w, r, false) {
		return
	}
	if err := h.proxy.Serve(r.Context(), w, r, cfg, rel); err != nil {
		if apt.IsNotFound(err) {
			api.SendError(w, "not found", http.StatusNotFound)
			return
		}
		sendErr(w, err)
		return
	}
	if h.metrics != nil && strings.HasSuffix(rel, ".deb") && r.Method == http.MethodGet {
		h.metrics.RecordRepoOperation("download", "apt-remote")
	}
}

func contentType(rel string) string {
	switch {
	case strings.HasSuffix(rel, ".deb"):
		return "application/vnd.debian.binary-package"
	case strings.HasSuffix(rel, ".gz"):
		return "application/gzip"
	case strings.HasSuffix(rel, ".gpg"), strings.HasSuffix(rel, "InRelease"):
		return "application/pgp-signature"
	}
	if ext := path.Ext(rel); ext != "" {
		if ct := mime.TypeByExtension(ext); ct != "" {
			return ct
		}
	}
	return "text/plain; charset=utf-8"
}

// --- admin -------------------------------------------------------------------

func (h *Handlers) remoteSummaries() []map[string]interface{} {
	out := []map[string]interface{}{}
	for _, c := range h.remotes.List() {
		if c.Kind() != remote.TypeAPT {
			continue
		}
		v := c.Public()
		files, bytes := h.proxy.Stats(c.Name)
		v["cache"] = map[string]interface{}{"files": files, "bytes": bytes}
		if h.syncStatus != nil {
			v["sync"] = h.syncStatus(c.Name)
		}
		out = append(out, v)
	}
	return out
}

// List serves GET /apt/repos: hosted repositories and APT remotes.
func (h *Handlers) List(w http.ResponseWriter, r *http.Request) {
	hosted, err := h.svc.List()
	if err != nil {
		sendErr(w, err)
		return
	}
	u := security.UserFromContext(r.Context())
	visible := hosted[:0]
	for _, s := range hosted {
		if s.Private && u == nil {
			continue
		}
		visible = append(visible, s)
	}
	api.SendJSON(w, map[string]interface{}{"items": visible, "remotes": h.remoteSummaries(), "fingerprint": h.svc.Signer().Fingerprint()}, http.StatusOK)
}

// Create serves POST /apt/repos.
func (h *Handlers) Create(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		Private     bool   `json:"private"`
	}
	if err := api.DecodeJSON(r, &req); err != nil {
		api.SendError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if cfg, err := h.remotes.Get(req.Name); err == nil && cfg.Kind() == remote.TypeAPT {
		api.SendError(w, "an APT remote with that name exists", http.StatusConflict)
		return
	}
	repo, err := h.svc.Create(req.Name, req.Description, req.Private)
	if err != nil {
		sendErr(w, err)
		return
	}
	h.logEvent(r, "apt.create", repo.Name, true, "")
	api.SendJSON(w, repo.Summary(), http.StatusCreated)
}

// Get serves GET /apt/repos/{name}.
func (h *Handlers) Get(w http.ResponseWriter, r *http.Request) {
	repo, err := h.svc.Get(mux.Vars(r)["name"])
	if err != nil {
		sendErr(w, err)
		return
	}
	if !h.requireRead(w, r, repo.Private) {
		return
	}
	api.SendJSON(w, repo, http.StatusOK)
}

// Update serves PUT /apt/repos/{name}.
func (h *Handlers) Update(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Description *string `json:"description"`
		Private     *bool   `json:"private"`
	}
	if err := api.DecodeJSON(r, &req); err != nil {
		api.SendError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	repo, err := h.svc.Update(mux.Vars(r)["name"], req.Description, req.Private)
	if err != nil {
		sendErr(w, err)
		return
	}
	h.logEvent(r, "apt.update", repo.Name, true, "")
	api.SendJSON(w, repo.Summary(), http.StatusOK)
}

// Delete serves DELETE /apt/repos/{name}.
func (h *Handlers) Delete(w http.ResponseWriter, r *http.Request) {
	name := mux.Vars(r)["name"]
	if err := h.svc.Delete(name); err != nil {
		sendErr(w, err)
		return
	}
	h.logEvent(r, "apt.delete", name, true, "")
	w.WriteHeader(http.StatusNoContent)
}

// Upload stores a .deb. Accepts a raw body or multipart form with a "file"
// part; distribution and component come from the query or form fields.
func (h *Handlers) Upload(w http.ResponseWriter, r *http.Request) {
	name := mux.Vars(r)["name"]
	dist := r.URL.Query().Get("distribution")
	comp := r.URL.Query().Get("component")
	var body io.Reader = r.Body
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if ct == "multipart/form-data" {
		if err := r.ParseMultipartForm(32 << 20); err != nil {
			api.SendError(w, "invalid multipart body", http.StatusBadRequest)
			return
		}
		f, _, err := r.FormFile("file")
		if err != nil {
			api.SendError(w, "multipart form needs a \"file\" part", http.StatusBadRequest)
			return
		}
		defer f.Close()
		body = f
		if dist == "" {
			dist = r.FormValue("distribution")
		}
		if comp == "" {
			comp = r.FormValue("component")
		}
	}
	if dist == "" {
		api.SendError(w, "distribution is required (for example jammy)", http.StatusBadRequest)
		return
	}
	if comp == "" {
		comp = "main"
	}
	uploader := ""
	if u := security.UserFromContext(r.Context()); u != nil {
		uploader = u.Username
	}
	pkg, err := h.svc.AddPackage(r.Context(), name, dist, comp, uploader, body)
	if err != nil {
		h.logEvent(r, "apt.upload", name, false, err.Error())
		sendErr(w, err)
		return
	}
	if h.metrics != nil {
		h.metrics.RecordRepoOperation("upload", "apt")
		h.metrics.AddUploadBytes(pkg.Size)
	}
	h.logEvent(r, "apt.upload", name+"/"+pkg.Filename, true, fmt.Sprintf("%s %s %s", pkg.Name, pkg.Version, pkg.Architecture))
	api.SendJSON(w, pkg, http.StatusCreated)
}

// RemovePackage serves DELETE /apt/repos/{name}/packages/{dist}/{component}/{arch}/{package}/{version}.
func (h *Handlers) RemovePackage(w http.ResponseWriter, r *http.Request) {
	v := mux.Vars(r)
	if err := h.svc.RemovePackage(v["name"], v["distribution"], v["component"], v["architecture"], v["package"], v["version"]); err != nil {
		sendErr(w, err)
		return
	}
	h.logEvent(r, "apt.remove", v["name"]+"/"+v["package"], true, v["version"])
	w.WriteHeader(http.StatusNoContent)
}
