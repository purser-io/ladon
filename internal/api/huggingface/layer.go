// Package huggingface implements the subset of the HuggingFace Hub HTTP API
// needed by huggingface_hub, huggingface-cli and the web UI.
package huggingface

import (
	"net/http"
	"strings"

	"github.com/gorilla/mux"
	"ladon/internal/api"
	"ladon/internal/audit"
	"ladon/internal/metrics"
	"ladon/internal/remote"
	"ladon/internal/repo"
	"ladon/internal/security"
)

// Layer serves the HuggingFace compatible routes.
type Layer struct {
	// loginGuard may reject password logins (e.g. when SSO is enforced).
	loginGuard func(*security.User) error
	repos      *repo.Service
	remotes    *remote.Manager
	security   *security.Manager
	audit      audit.Logger
	metrics    *metrics.Metrics
	publicURL  string
}

// New creates a Layer. publicURL may be empty, in which case absolute URLs
// are derived from each request. remotes may be nil to disable pull-through.
func New(repos *repo.Service, remotes *remote.Manager, sec *security.Manager, aud audit.Logger, m *metrics.Metrics, publicURL string) *Layer {
	return &Layer{repos: repos, remotes: remotes, security: sec, audit: aud, metrics: m, publicURL: strings.TrimRight(publicURL, "/")}
}

// RegisterRemoteRoutes mounts read-only HuggingFace routes under
// /remotes/{remote}, so HF_ENDPOINT=https://host/remotes/<name> pins a
// client to one upstream, like a dedicated remote repository key.
func (h *Layer) RegisterRemoteRoutes(root *mux.Router) {
	r := root.PathPrefix("/remotes/{remote}").Subrouter()
	r.HandleFunc("/api/whoami-v2", h.security.RequireUser(h.WhoAmI)).Methods(http.MethodGet)
	for _, t := range repo.AllTypes {
		typed := h.typed(t)
		p := "/api/" + t.Plural()
		r.HandleFunc(p, typed.List).Methods(http.MethodGet)
		r.HandleFunc(p+"/{namespace}/{repo}", typed.Info).Methods(http.MethodGet)
		r.HandleFunc(p+"/{namespace}/{repo}/revision/{rev}", typed.Info).Methods(http.MethodGet)
		r.HandleFunc(p+"/{namespace}/{repo}/tree/{rev}", typed.Tree).Methods(http.MethodGet)
		r.HandleFunc(p+"/{namespace}/{repo}/tree/{rev}/{path:.*}", typed.Tree).Methods(http.MethodGet)
		r.HandleFunc(p+"/{namespace}/{repo}/resolve/{rev}/{path:.*}", typed.Resolve).Methods(http.MethodGet, http.MethodHead)
		prefix := ""
		if t != repo.Model {
			prefix = "/" + t.Plural()
		}
		r.HandleFunc(prefix+"/{namespace}/{repo}/resolve/{rev}/{path:.*}", typed.Resolve).Methods(http.MethodGet, http.MethodHead)
	}
}

// RegisterAPIRoutes mounts routes that live under the /api prefix.
func (h *Layer) RegisterAPIRoutes(r *mux.Router) {
	sec := h.security

	r.HandleFunc("/login", h.Login).Methods(http.MethodPost)
	r.HandleFunc("/logout", h.Logout).Methods(http.MethodPost)
	r.HandleFunc("/whoami-v2", sec.RequireUser(h.WhoAmI)).Methods(http.MethodGet)

	r.HandleFunc("/token", sec.RequireUser(h.ListTokens)).Methods(http.MethodGet)
	r.HandleFunc("/token", sec.RequireUser(h.CreateToken)).Methods(http.MethodPost)
	r.HandleFunc("/token", sec.RequireUser(h.RevokeToken)).Methods(http.MethodDelete)
	r.HandleFunc("/tokens", sec.RequireUser(h.ListTokens)).Methods(http.MethodGet)
	r.HandleFunc("/tokens", sec.RequireUser(h.CreateToken)).Methods(http.MethodPost)
	r.HandleFunc("/tokens/{id}", sec.RequireUser(h.RevokeToken)).Methods(http.MethodDelete)

	r.HandleFunc("/repos/create", sec.Require(security.ScopeWrite, h.CreateRepo)).Methods(http.MethodPost)
	r.HandleFunc("/repos/delete", sec.Require(security.ScopeDelete, h.DeleteRepoByBody)).Methods(http.MethodDelete)
	r.HandleFunc("/repos/{type}/{namespace}/{repo}", sec.Require(security.ScopeDelete, h.DeleteRepoByPath)).Methods(http.MethodDelete)

	r.HandleFunc("/search", h.SearchAll).Methods(http.MethodGet)

	r.HandleFunc("/lfs/upload/{oid}", h.LFSUpload).Methods(http.MethodPut)
	r.HandleFunc("/lfs/verify", h.LFSVerify).Methods(http.MethodPost)

	for _, t := range repo.AllTypes {
		p := "/" + t.Plural()
		typed := h.typed(t)
		r.HandleFunc(p, typed.List).Methods(http.MethodGet)
		r.HandleFunc(p+"/{namespace}/{repo}", typed.Info).Methods(http.MethodGet)
		r.HandleFunc(p+"/{namespace}/{repo}/revision/{rev}", typed.Info).Methods(http.MethodGet)
		r.HandleFunc(p+"/{namespace}/{repo}", sec.Require(security.ScopeWrite, typed.CreateLegacy)).Methods(http.MethodPost)
		r.HandleFunc(p+"/{namespace}/{repo}/settings", sec.Require(security.ScopeWrite, typed.UpdateSettings)).Methods(http.MethodPut)
		r.HandleFunc(p+"/{namespace}/{repo}/tree/{rev}", typed.Tree).Methods(http.MethodGet)
		r.HandleFunc(p+"/{namespace}/{repo}/tree/{rev}/{path:.*}", typed.Tree).Methods(http.MethodGet)
		r.HandleFunc(p+"/{namespace}/{repo}/resolve/{rev}/{path:.*}", typed.Resolve).Methods(http.MethodGet, http.MethodHead)
		r.HandleFunc(p+"/{namespace}/{repo}/preupload/{rev}", sec.Require(security.ScopeWrite, typed.Preupload)).Methods(http.MethodPost)
		r.HandleFunc(p+"/{namespace}/{repo}/commit/{rev}", sec.Require(security.ScopeWrite, typed.Commit)).Methods(http.MethodPost)
		r.HandleFunc(p+"/{namespace}/{repo}/files/{path:.*}", sec.Require(security.ScopeDelete, typed.DeleteFile)).Methods(http.MethodDelete)
	}

	// Direct upload used by the web UI: POST raw bytes to a path.
	r.HandleFunc("/upload/{type}/{namespace}/{repo}/{path:.*}", sec.Require(security.ScopeWrite, h.DirectUpload)).Methods(http.MethodPost)

	// Generic model resolve kept for older clients that prefix /api.
	r.HandleFunc("/{namespace}/{repo}/resolve/{rev}/{path:.*}", h.typed(repo.Model).Resolve).Methods(http.MethodGet, http.MethodHead)
}

// RegisterRootRoutes mounts routes huggingface_hub expects at the server root.
func (h *Layer) RegisterRootRoutes(r *mux.Router) {
	sec := h.security
	for _, t := range repo.AllTypes {
		prefix := ""
		if t != repo.Model {
			prefix = "/" + t.Plural()
		}
		typed := h.typed(t)
		r.HandleFunc(prefix+"/{namespace}/{repo}.git/info/lfs/objects/batch", sec.Require(security.ScopeWrite, typed.LFSBatch)).Methods(http.MethodPost)
		r.HandleFunc(prefix+"/{namespace}/{repo}/resolve/{rev}/{path:.*}", typed.Resolve).Methods(http.MethodGet, http.MethodHead)
	}
}

// baseURL returns the absolute URL prefix for links in responses.
func (h *Layer) baseURL(r *http.Request) string {
	if h.publicURL != "" {
		return h.publicURL
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if fp := r.Header.Get("X-Forwarded-Proto"); fp != "" {
		scheme = fp
	}
	host := r.Host
	if fh := r.Header.Get("X-Forwarded-Host"); fh != "" {
		host = fh
	}
	return scheme + "://" + host
}

func (h *Layer) logEvent(r *http.Request, action, resource string, success bool, details string) {
	if h.audit == nil {
		return
	}
	e := audit.FromRequest(r, action, resource, success)
	e.Details = details
	if u := security.UserFromContext(r.Context()); u != nil {
		e.UserID = u.ID
		e.Username = u.Username
	} else {
		e.Username = "anonymous"
	}
	_ = h.audit.Log(r.Context(), e)
}

func (h *Layer) recordOp(op string, t repo.Type) {
	if h.metrics != nil {
		h.metrics.RecordRepoOperation(op, string(t))
	}
}

// authorizeRepo reports whether the caller may perform action on m.
//
// Administrators always may. Otherwise the caller needs the scope, and when
// the repository is restricted to groups they must belong to one of them.
// Public repositories stay readable by anyone the policy allows, so group
// restrictions only gate reads of private repositories.
func (h *Layer) authorizeRepo(r *http.Request, m *repo.Meta, action string) bool {
	u := security.UserFromContext(r.Context())
	if u != nil && u.IsAdmin && !u.Disabled {
		return true
	}
	if action == security.ScopeRead && !m.Private {
		return h.security.Authorize(r.Context(), u, action)
	}
	if u == nil {
		return false
	}
	if !h.security.Authorize(r.Context(), u, action) {
		return false
	}
	if len(m.Groups) > 0 && !u.InAnyGroup(m.Groups) {
		return false
	}
	return true
}

// canRead reports whether the caller may read m.
func (h *Layer) canRead(r *http.Request, m *repo.Meta) bool {
	return h.authorizeRepo(r, m, security.ScopeRead)
}

// requireRepo loads a repository and checks action; it writes the error
// response and returns nil when the caller may not proceed.
func (h *Layer) requireRepo(w http.ResponseWriter, r *http.Request, t repo.Type, ns, name, action string) *repo.Meta {
	m, err := h.repos.Get(t, ns, name)
	if err != nil {
		api.SendRepoError(w, err)
		return nil
	}
	if h.authorizeRepo(r, m, action) {
		return m
	}
	if security.UserFromContext(r.Context()) == nil {
		w.Header().Set("WWW-Authenticate", `Bearer realm="ladon"`)
		api.SendError(w, "authentication required", http.StatusUnauthorized)
	} else if len(m.Groups) > 0 && action != security.ScopeRead || (m.Private && len(m.Groups) > 0) {
		api.SendError(w, "this repository is restricted to groups: "+strings.Join(m.Groups, ", "), http.StatusForbidden)
	} else {
		api.SendError(w, "insufficient permissions", http.StatusForbidden)
	}
	return nil
}

// SetLoginGuard installs a check run after a successful password login.
func (h *Layer) SetLoginGuard(fn func(*security.User) error) { h.loginGuard = fn }
