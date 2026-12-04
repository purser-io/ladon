// Package v1 serves the administrative API used by the web UI: users,
// groups, repositories, audit log, metrics and settings. The same routes
// are mounted under /api and /v1.
package v1

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	_ "image/jpeg" // registers the decoder used to validate logos
	_ "image/png"  // registers the decoder used to validate logos
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/mux"
	"ladon/internal/api"
	"ladon/internal/audit"
	"ladon/internal/certs"
	"ladon/internal/gc"
	"ladon/internal/metrics"
	"ladon/internal/remote"
	"ladon/internal/remotesync"
	"ladon/internal/repo"
	"ladon/internal/security"
	"ladon/internal/storage"
	"ladon/pkg/version"
)

// Handlers serves the admin API.
type Handlers struct {
	repos      *repo.Service
	remotes    *remote.Manager
	blobs      storage.Storage
	security   *security.Manager
	audit      audit.Logger
	metrics    *metrics.Metrics
	settings   *settingsStore
	storageDir string
	started    time.Time
	// nameTaken lets other subsystems (APT repositories) reserve names so a
	// remote cannot shadow a hosted repository.
	nameTaken func(string) bool
	aptStats  func(string) (int, int64)
	pypiStats func(string) (int, int, int64)
	syncer    *remotesync.Syncer
	gc        *gc.Collector
	gcGrace   time.Duration
	gcEvery   time.Duration
}

// SetGC wires the garbage collector and its defaults.
func (h *Handlers) SetGC(c *gc.Collector, grace, interval time.Duration) {
	h.gc, h.gcGrace, h.gcEvery = c, grace, interval
}

// SetNameGuard registers a check run before creating a remote.
func (h *Handlers) SetNameGuard(fn func(string) bool) { h.nameTaken = fn }

// SetSyncer registers the remote cache syncer.
func (h *Handlers) SetSyncer(s *remotesync.Syncer) { h.syncer = s }

// SetPyPIStats registers the PyPI cache statistics provider.
func (h *Handlers) SetPyPIStats(fn func(string) (int, int, int64)) { h.pypiStats = fn }

// SetAPTStats registers the APT cache statistics provider.
func (h *Handlers) SetAPTStats(fn func(string) (int, int64)) { h.aptStats = fn }

// New creates the admin handlers. storageDir hosts settings.json.
func New(repos *repo.Service, remotes *remote.Manager, blobs storage.Storage, sec *security.Manager, aud audit.Logger, m *metrics.Metrics, storageDir string) (*Handlers, error) {
	settings, err := newSettingsStore(storageDir)
	if err != nil {
		return nil, fmt.Errorf("load settings: %w", err)
	}
	return &Handlers{repos: repos, remotes: remotes, blobs: blobs, security: sec, audit: aud, metrics: m, settings: settings, storageDir: storageDir, started: time.Now()}, nil
}

// RegisterRoutes mounts the admin API on r.
func (h *Handlers) RegisterRoutes(r *mux.Router) {
	sec := h.security
	r.HandleFunc("/health", h.Health).Methods(http.MethodGet)

	r.HandleFunc("/users", sec.RequireAdmin(h.ListUsers)).Methods(http.MethodGet)
	r.HandleFunc("/users", sec.RequireAdmin(h.CreateUser)).Methods(http.MethodPost)
	r.HandleFunc("/users/{username}", sec.RequireUser(h.GetUser)).Methods(http.MethodGet)
	r.HandleFunc("/users/{username}", sec.RequireUser(h.UpdateUser)).Methods(http.MethodPut, http.MethodPatch)
	r.HandleFunc("/users/{username}", sec.RequireAdmin(h.DeleteUser)).Methods(http.MethodDelete)
	r.HandleFunc("/users/{username}/groups/{group}", sec.RequireAdmin(h.AddUserToGroup)).Methods(http.MethodPost)
	r.HandleFunc("/users/{username}/groups/{group}", sec.RequireAdmin(h.RemoveUserFromGroup)).Methods(http.MethodDelete)

	r.HandleFunc("/groups", sec.RequireUser(h.ListGroups)).Methods(http.MethodGet)
	r.HandleFunc("/groups", sec.RequireAdmin(h.CreateGroup)).Methods(http.MethodPost)
	r.HandleFunc("/groups/{name}", sec.RequireUser(h.GetGroup)).Methods(http.MethodGet)
	r.HandleFunc("/groups/{name}", sec.RequireAdmin(h.UpdateGroup)).Methods(http.MethodPut, http.MethodPatch)
	r.HandleFunc("/groups/{name}", sec.RequireAdmin(h.DeleteGroup)).Methods(http.MethodDelete)

	r.HandleFunc("/repositories", h.ListRepositories).Methods(http.MethodGet)
	r.HandleFunc("/repositories", sec.Require(security.ScopeWrite, h.CreateRepository)).Methods(http.MethodPost)
	r.HandleFunc("/repositories/{namespace}/{name}", h.GetRepository).Methods(http.MethodGet)
	r.HandleFunc("/repositories/{namespace}/{name}", sec.Require(security.ScopeDelete, h.DeleteRepository)).Methods(http.MethodDelete)
	r.HandleFunc("/repositories/{namespace}/{name}/groups", sec.RequireAdmin(h.SetRepositoryGroups)).Methods(http.MethodPut)

	r.HandleFunc("/remotes", sec.RequireUser(h.ListRemotes)).Methods(http.MethodGet)
	r.HandleFunc("/remotes", sec.RequireAdmin(h.CreateRemote)).Methods(http.MethodPost)
	r.HandleFunc("/remotes/{name}", sec.RequireUser(h.GetRemote)).Methods(http.MethodGet)
	r.HandleFunc("/remotes/{name}", sec.RequireAdmin(h.UpdateRemote)).Methods(http.MethodPut, http.MethodPatch)
	r.HandleFunc("/remotes/{name}", sec.RequireAdmin(h.DeleteRemote)).Methods(http.MethodDelete)
	r.HandleFunc("/remotes/{name}/cache", sec.RequireAdmin(h.PurgeRemote)).Methods(http.MethodDelete)
	r.HandleFunc("/remotes/{name}/sync", sec.RequireAdmin(h.SyncRemote)).Methods(http.MethodPost)
	r.HandleFunc("/remotes/{name}/sync", sec.RequireAdmin(h.SyncStatus)).Methods(http.MethodGet)
	r.HandleFunc("/system/certificates", sec.RequireAdmin(h.Certificates)).Methods(http.MethodGet)
	r.HandleFunc("/remotes/{name}/repositories", sec.RequireUser(h.ListRemoteRepositories)).Methods(http.MethodGet)

	r.HandleFunc("/blobs", sec.Require(security.ScopeWrite, h.UploadBlob)).Methods(http.MethodPost)
	r.HandleFunc("/blobs/{hash}", sec.Require(security.ScopeRead, h.GetBlob)).Methods(http.MethodGet, http.MethodHead)

	r.HandleFunc("/permissions", h.ListPermissions).Methods(http.MethodGet)
	r.HandleFunc("/permissions/{id}", h.GetPermission).Methods(http.MethodGet)

	r.HandleFunc("/audit", sec.RequireAdmin(h.GetAuditLogs)).Methods(http.MethodGet)
	r.HandleFunc("/audit/events", sec.RequireAdmin(h.GetAuditLogs)).Methods(http.MethodGet)
	r.HandleFunc("/audit/stats", sec.RequireAdmin(h.GetAuditStats)).Methods(http.MethodGet)

	r.HandleFunc("/metrics", sec.RequireUser(h.GetMetrics)).Methods(http.MethodGet)

	r.HandleFunc("/storage", sec.RequireAdmin(h.StorageInfo)).Methods(http.MethodGet)
	r.HandleFunc("/storage/gc", sec.RequireAdmin(h.RunGC)).Methods(http.MethodPost)

	h.RegisterSettingsRoutes(r, "/settings")
}

// RegisterBrandingRoutes mounts the public branding endpoints at prefix.
func (h *Handlers) RegisterBrandingRoutes(r *mux.Router, prefix string) {
	sec := h.security
	r.HandleFunc(prefix, h.GetBranding).Methods(http.MethodGet)
	r.HandleFunc(prefix+"/logo", h.GetLogo).Methods(http.MethodGet, http.MethodHead)
	r.HandleFunc(prefix+"/logo", sec.RequireAdmin(h.PutLogo)).Methods(http.MethodPut, http.MethodPost)
	r.HandleFunc(prefix+"/logo", sec.RequireAdmin(h.DeleteLogo)).Methods(http.MethodDelete)
	r.HandleFunc(prefix+"/backdrop", h.GetBackdrop).Methods(http.MethodGet, http.MethodHead)
	r.HandleFunc(prefix+"/backdrop", sec.RequireAdmin(h.PutBackdrop)).Methods(http.MethodPut, http.MethodPost)
	r.HandleFunc(prefix+"/backdrop", sec.RequireAdmin(h.DeleteBackdrop)).Methods(http.MethodDelete)
}

// RegisterSettingsRoutes mounts the settings endpoints at prefix.
func (h *Handlers) RegisterSettingsRoutes(r *mux.Router, prefix string) {
	sec := h.security
	r.HandleFunc(prefix, sec.RequireUser(h.GetSettings)).Methods(http.MethodGet)
	r.HandleFunc(prefix, sec.RequireAdmin(h.UpdateSettings)).Methods(http.MethodPut)
	r.HandleFunc(prefix+"/test-webhook", sec.RequireAdmin(h.TestWebhook)).Methods(http.MethodPost)
	r.HandleFunc(prefix+"/test-email", sec.RequireAdmin(h.TestEmail)).Methods(http.MethodPost)
	r.HandleFunc(prefix+"/{section}", sec.RequireUser(h.GetSettings)).Methods(http.MethodGet)
	r.HandleFunc(prefix+"/{section}", sec.RequireAdmin(h.UpdateSettings)).Methods(http.MethodPut)
}

func (h *Handlers) logEvent(r *http.Request, action, resource string, success bool, details string) {
	if h.audit == nil {
		return
	}
	e := audit.FromRequest(r, action, resource, success)
	e.Details = details
	if u := security.UserFromContext(r.Context()); u != nil {
		e.UserID = u.ID
		e.Username = u.Username
	}
	_ = h.audit.Log(r.Context(), e)
}

// Health reports liveness and basic storage status.
func (h *Handlers) Health(w http.ResponseWriter, r *http.Request) {
	status := http.StatusOK
	storageStatus := "ok"
	if _, err := h.repos.List(""); err != nil {
		status = http.StatusServiceUnavailable
		storageStatus = err.Error()
	}
	api.SendJSON(w, map[string]interface{}{
		"status":  map[bool]string{true: "healthy", false: "degraded"}[status == http.StatusOK],
		"version": version.Version,
		"storage": storageStatus,
		"blobs":   h.blobs.Describe(),
		"uptime":  time.Since(h.started).Round(time.Second).String(),
		"time":    time.Now().UTC(),
	}, status)
}

// --- users -------------------------------------------------------------------

type userView struct {
	ID          string     `json:"id"`
	Username    string     `json:"username"`
	Email       string     `json:"email"`
	Role        string     `json:"role"`
	Status      string     `json:"status"`
	IsAdmin     bool       `json:"is_admin"`
	Disabled    bool       `json:"disabled"`
	Scopes      []string   `json:"scopes"`
	Permissions []string   `json:"permissions"`
	Groups      []string   `json:"groups"`
	CreatedAt   time.Time  `json:"createdAt"`
	LastLogin   *time.Time `json:"lastLogin,omitempty"`
	AuthSource  string     `json:"authSource"`
}

func (h *Handlers) toUserView(ctx context.Context, u *security.User) userView {
	scopes := h.security.EffectiveScopes(ctx, u)
	role := "viewer"
	switch {
	case u.IsAdmin:
		role = "admin"
	case containsScope(scopes, security.ScopeWrite):
		role = "user"
	}
	status := "active"
	if u.Disabled {
		status = "disabled"
	}
	v := userView{
		ID: u.ID, Username: u.Username, Email: u.Email, Role: role, Status: status,
		IsAdmin: u.IsAdmin, Disabled: u.Disabled, Scopes: u.Scopes, Permissions: scopes,
		Groups: u.Groups, CreatedAt: u.CreatedAt, AuthSource: "local",
	}
	if u.AuthSource != "" {
		v.AuthSource = u.AuthSource
	}
	if !u.LastLoginAt.IsZero() {
		t := u.LastLoginAt
		v.LastLogin = &t
	}
	return v
}

func containsScope(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func scopesForRole(role string) (isAdmin bool, scopes []string, ok bool) {
	switch strings.ToLower(role) {
	case "admin":
		return true, security.AllScopes, true
	case "user", "developer", "writer":
		return false, []string{security.ScopeRead, security.ScopeWrite}, true
	case "viewer", "reader":
		return false, []string{security.ScopeRead}, true
	}
	return false, nil, false
}

// ListUsers serves GET /users with optional search, role and status filters.
func (h *Handlers) ListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := h.security.Store().ListUsers(r.Context())
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	q := strings.ToLower(r.URL.Query().Get("search"))
	role := strings.ToLower(r.URL.Query().Get("role"))
	status := strings.ToLower(r.URL.Query().Get("status"))
	out := make([]userView, 0, len(users))
	for _, u := range users {
		v := h.toUserView(r.Context(), u)
		if q != "" && !strings.Contains(strings.ToLower(v.Username), q) && !strings.Contains(strings.ToLower(v.Email), q) {
			continue
		}
		if role != "" && role != "all" && v.Role != role {
			continue
		}
		if status != "" && status != "all" && v.Status != status {
			continue
		}
		out = append(out, v)
	}
	if limit, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && limit > 0 && limit < len(out) {
		out = out[:limit]
	}
	api.SendJSON(w, map[string]interface{}{"total": len(out), "items": out}, http.StatusOK)
}

type userRequest struct {
	Username string   `json:"username"`
	Email    *string  `json:"email"`
	Password *string  `json:"password"`
	Role     *string  `json:"role"`
	Status   *string  `json:"status"`
	IsAdmin  *bool    `json:"is_admin"`
	Disabled *bool    `json:"disabled"`
	Scopes   []string `json:"scopes"`
	Groups   []string `json:"groups"`
}

// CreateUser serves POST /users.
func (h *Handlers) CreateUser(w http.ResponseWriter, r *http.Request) {
	var req userRequest
	if err := api.DecodeJSON(r, &req); err != nil {
		api.SendError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if req.Password == nil {
		api.SendError(w, "password is required", http.StatusBadRequest)
		return
	}
	p := security.CreateUserParams{Username: strings.TrimSpace(req.Username), Password: *req.Password, Groups: req.Groups, Scopes: req.Scopes}
	if req.Email != nil {
		p.Email = *req.Email
	}
	if req.Role != nil {
		isAdmin, scopes, ok := scopesForRole(*req.Role)
		if !ok {
			api.SendError(w, "role must be admin, user or viewer", http.StatusBadRequest)
			return
		}
		p.IsAdmin, p.Scopes = isAdmin, scopes
	}
	if req.IsAdmin != nil {
		p.IsAdmin = *req.IsAdmin
	}
	if req.Status != nil {
		p.Disabled = strings.EqualFold(*req.Status, "disabled")
	}
	if req.Disabled != nil {
		p.Disabled = *req.Disabled
	}
	u, err := h.security.CreateUser(r.Context(), p)
	if err != nil {
		h.logEvent(r, "user.create", p.Username, false, err.Error())
		api.SendRepoError(w, err)
		return
	}
	h.logEvent(r, "user.create", u.Username, true, "")
	api.SendJSON(w, h.toUserView(r.Context(), u), http.StatusCreated)
}

// GetUser serves GET /users/{username}. Non-admins may only read themselves.
func (h *Handlers) GetUser(w http.ResponseWriter, r *http.Request) {
	username := mux.Vars(r)["username"]
	caller := security.UserFromContext(r.Context())
	if !caller.IsAdmin && caller.Username != username {
		api.SendError(w, "insufficient permissions", http.StatusForbidden)
		return
	}
	u, err := h.security.Store().GetUserByUsername(r.Context(), username)
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	api.SendJSON(w, h.toUserView(r.Context(), u), http.StatusOK)
}

// UpdateUser serves PUT /users/{username}. Non-admins may change only their
// own email and password.
func (h *Handlers) UpdateUser(w http.ResponseWriter, r *http.Request) {
	username := mux.Vars(r)["username"]
	caller := security.UserFromContext(r.Context())
	var req userRequest
	if err := api.DecodeJSON(r, &req); err != nil {
		api.SendError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	p := security.UpdateUserParams{Email: req.Email, Password: req.Password}
	if caller.IsAdmin {
		if req.Role != nil {
			isAdmin, scopes, ok := scopesForRole(*req.Role)
			if !ok {
				api.SendError(w, "role must be admin, user or viewer", http.StatusBadRequest)
				return
			}
			p.IsAdmin, p.Scopes = &isAdmin, scopes
		}
		if req.IsAdmin != nil {
			p.IsAdmin = req.IsAdmin
		}
		if req.Scopes != nil {
			p.Scopes = req.Scopes
		}
		if req.Status != nil {
			d := strings.EqualFold(*req.Status, "disabled")
			p.Disabled = &d
		}
		if req.Disabled != nil {
			p.Disabled = req.Disabled
		}
		p.Groups = req.Groups
		if username == caller.Username && ((p.IsAdmin != nil && !*p.IsAdmin) || (p.Disabled != nil && *p.Disabled)) {
			api.SendError(w, "you cannot demote or disable your own account", http.StatusBadRequest)
			return
		}
	} else if caller.Username != username {
		api.SendError(w, "insufficient permissions", http.StatusForbidden)
		return
	}
	u, err := h.security.UpdateUser(r.Context(), username, p)
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	h.logEvent(r, "user.update", username, true, "")
	api.SendJSON(w, h.toUserView(r.Context(), u), http.StatusOK)
}

// DeleteUser serves DELETE /users/{username}.
func (h *Handlers) DeleteUser(w http.ResponseWriter, r *http.Request) {
	username := mux.Vars(r)["username"]
	if security.UserFromContext(r.Context()).Username == username {
		api.SendError(w, "you cannot delete your own account", http.StatusBadRequest)
		return
	}
	if err := h.security.DeleteUser(r.Context(), username); err != nil {
		api.SendRepoError(w, err)
		return
	}
	h.logEvent(r, "user.delete", username, true, "")
	w.WriteHeader(http.StatusNoContent)
}

// AddUserToGroup serves POST /users/{username}/groups/{group}.
func (h *Handlers) AddUserToGroup(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	if err := h.security.AddUserToGroup(r.Context(), vars["username"], vars["group"]); err != nil {
		api.SendRepoError(w, err)
		return
	}
	h.logEvent(r, "group.add_member", vars["group"], true, vars["username"])
	api.SendJSON(w, map[string]string{"message": "added"}, http.StatusOK)
}

// RemoveUserFromGroup serves DELETE /users/{username}/groups/{group}.
func (h *Handlers) RemoveUserFromGroup(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	if err := h.security.RemoveUserFromGroup(r.Context(), vars["username"], vars["group"]); err != nil {
		api.SendRepoError(w, err)
		return
	}
	h.logEvent(r, "group.remove_member", vars["group"], true, vars["username"])
	api.SendJSON(w, map[string]string{"message": "removed"}, http.StatusOK)
}

// --- groups ------------------------------------------------------------------

type groupView struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	Members     []string  `json:"members"`
	Permissions []string  `json:"permissions"`
	CreatedAt   time.Time `json:"createdAt"`
}

func toGroupView(g *security.Group) groupView {
	return groupView{ID: g.Name, Name: g.Name, Description: g.Description, Members: g.Members, Permissions: g.Permissions, CreatedAt: g.CreatedAt}
}

// ListGroups serves GET /groups.
func (h *Handlers) ListGroups(w http.ResponseWriter, r *http.Request) {
	groups, err := h.security.Store().ListGroups(r.Context())
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	q := strings.ToLower(r.URL.Query().Get("search"))
	out := make([]groupView, 0, len(groups))
	for _, g := range groups {
		if q != "" && !strings.Contains(strings.ToLower(g.Name), q) && !strings.Contains(strings.ToLower(g.Description), q) {
			continue
		}
		out = append(out, toGroupView(g))
	}
	api.SendJSON(w, map[string]interface{}{"total": len(out), "items": out}, http.StatusOK)
}

type groupRequest struct {
	Name        string   `json:"name"`
	Description *string  `json:"description"`
	Permissions []string `json:"permissions"`
	Members     []string `json:"members"`
}

// CreateGroup serves POST /groups.
func (h *Handlers) CreateGroup(w http.ResponseWriter, r *http.Request) {
	var req groupRequest
	if err := api.DecodeJSON(r, &req); err != nil {
		api.SendError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	desc := ""
	if req.Description != nil {
		desc = *req.Description
	}
	g, err := h.security.CreateGroup(r.Context(), strings.TrimSpace(req.Name), desc, req.Permissions)
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	for _, m := range req.Members {
		_ = h.security.AddUserToGroup(r.Context(), m, g.Name)
	}
	g, _ = h.security.Store().GetGroup(r.Context(), g.Name)
	h.logEvent(r, "group.create", g.Name, true, "")
	api.SendJSON(w, toGroupView(g), http.StatusCreated)
}

// GetGroup serves GET /groups/{name}.
func (h *Handlers) GetGroup(w http.ResponseWriter, r *http.Request) {
	g, err := h.security.Store().GetGroup(r.Context(), mux.Vars(r)["name"])
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	api.SendJSON(w, toGroupView(g), http.StatusOK)
}

// UpdateGroup serves PUT /groups/{name}.
func (h *Handlers) UpdateGroup(w http.ResponseWriter, r *http.Request) {
	name := mux.Vars(r)["name"]
	var req groupRequest
	if err := api.DecodeJSON(r, &req); err != nil {
		api.SendError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	g, err := h.security.UpdateGroup(r.Context(), name, req.Description, req.Permissions)
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	if req.Members != nil {
		for _, m := range g.Members {
			if !containsScope(req.Members, m) {
				_ = h.security.RemoveUserFromGroup(r.Context(), m, name)
			}
		}
		for _, m := range req.Members {
			_ = h.security.AddUserToGroup(r.Context(), m, name)
		}
		g, _ = h.security.Store().GetGroup(r.Context(), name)
	}
	h.logEvent(r, "group.update", name, true, "")
	api.SendJSON(w, toGroupView(g), http.StatusOK)
}

// DeleteGroup serves DELETE /groups/{name}.
func (h *Handlers) DeleteGroup(w http.ResponseWriter, r *http.Request) {
	name := mux.Vars(r)["name"]
	if err := h.security.DeleteGroup(r.Context(), name); err != nil {
		api.SendRepoError(w, err)
		return
	}
	h.logEvent(r, "group.delete", name, true, "")
	w.WriteHeader(http.StatusNoContent)
}

// --- repositories ------------------------------------------------------------

func (h *Handlers) repoView(m *repo.Meta) map[string]interface{} {
	v := map[string]interface{}{
		"id":           m.ID,
		"name":         m.Name,
		"namespace":    m.Namespace,
		"type":         string(m.Type),
		"format":       "huggingface",
		"private":      m.Private,
		"groups":       m.Groups,
		"description":  m.Description,
		"sha":          m.Sha,
		"createdAt":    m.CreatedAt,
		"lastModified": m.LastModified,
	}
	if m.IsCached() {
		v["source"] = m.Source
		v["cached"] = true
		v["syncedAt"] = m.SyncedAt
	}
	return v
}

// canRead mirrors the HuggingFace layer's rule: admins always, public
// repositories per policy, private ones need read scope and group
// membership when the repository is restricted.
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

// SetRepositoryGroups serves PUT /repositories/{namespace}/{name}/groups
// with {"groups": [...]} (admin only). Every group must exist.
func (h *Handlers) SetRepositoryGroups(w http.ResponseWriter, r *http.Request) {
	m, err := h.findRepo(r)
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	if m.IsCached() {
		api.SendError(w, "cached remote repositories cannot be restricted; control access on the remote instead", http.StatusBadRequest)
		return
	}
	var body struct {
		Groups []string `json:"groups"`
	}
	if err := api.DecodeJSON(r, &body); err != nil {
		api.SendError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	for _, g := range body.Groups {
		if _, err := h.security.Store().GetGroup(r.Context(), g); err != nil {
			api.SendError(w, fmt.Sprintf("group %q does not exist", g), http.StatusBadRequest)
			return
		}
	}
	updated, err := h.repos.UpdateGroups(m.Type, m.Namespace, m.Name, body.Groups)
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	h.logEvent(r, "repo.groups", string(m.Type)+"/"+m.ID, true, strings.Join(updated.Groups, ","))
	api.SendJSON(w, h.repoView(updated), http.StatusOK)
}

// ListRepositories serves GET /repositories across all types.
func (h *Handlers) ListRepositories(w http.ResponseWriter, r *http.Request) {
	t := repo.Type("")
	if raw := r.URL.Query().Get("type"); raw != "" {
		parsed, err := repo.ParseType(raw)
		if err != nil {
			api.SendRepoError(w, err)
			return
		}
		t = parsed
	}
	repos, err := h.repos.List(t)
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	if h.remotes != nil {
		for _, hit := range h.remotes.Cached() {
			if t == "" || hit.Meta.Type == t {
				repos = append(repos, hit.Meta)
			}
		}
	}
	q := strings.ToLower(r.URL.Query().Get("search"))
	out := make([]map[string]interface{}, 0, len(repos))
	for _, m := range repos {
		if !h.canRead(r, m) {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(m.ID), q) {
			continue
		}
		out = append(out, h.repoView(m))
	}
	api.SendJSON(w, map[string]interface{}{"total": len(out), "items": out}, http.StatusOK)
}

// CreateRepository serves POST /repositories.
func (h *Handlers) CreateRepository(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name        string `json:"name"`
		Namespace   string `json:"namespace"`
		Type        string `json:"type"`
		Private     bool   `json:"private"`
		Description string `json:"description"`
	}
	if err := api.DecodeJSON(r, &req); err != nil {
		api.SendError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	t, err := repo.ParseType(req.Type)
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	ns, name := req.Namespace, req.Name
	if i := strings.Index(name, "/"); i >= 0 {
		ns, name = name[:i], name[i+1:]
	}
	if ns == "" {
		ns = security.UserFromContext(r.Context()).Username
	}
	m, err := h.repos.Create(t, ns, name, req.Private)
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	if req.Description != "" {
		m, _ = h.repos.Update(t, ns, name, nil, &req.Description)
	}
	h.logEvent(r, "repo.create", string(t)+"/"+m.ID, true, "")
	api.SendJSON(w, h.repoView(m), http.StatusCreated)
}

func (h *Handlers) findRepo(r *http.Request) (*repo.Meta, error) {
	vars := mux.Vars(r)
	if raw := r.URL.Query().Get("type"); raw != "" {
		t, err := repo.ParseType(raw)
		if err != nil {
			return nil, err
		}
		m, err := h.repos.Get(t, vars["namespace"], vars["name"])
		if errors.Is(err, repo.ErrNotFound) && h.remotes != nil {
			if hit, ok := h.remotes.FindCached(t, vars["namespace"], vars["name"]); ok {
				return hit.Meta, nil
			}
		}
		return m, err
	}
	for _, t := range repo.AllTypes {
		if m, err := h.repos.Get(t, vars["namespace"], vars["name"]); err == nil {
			return m, nil
		}
	}
	if h.remotes != nil {
		for _, t := range repo.AllTypes {
			if hit, ok := h.remotes.FindCached(t, vars["namespace"], vars["name"]); ok {
				return hit.Meta, nil
			}
		}
	}
	return nil, repo.ErrNotFound
}

// GetRepository serves GET /repositories/{namespace}/{name}.
func (h *Handlers) GetRepository(w http.ResponseWriter, r *http.Request) {
	m, err := h.findRepo(r)
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	if !h.canRead(r, m) {
		api.SendError(w, "insufficient permissions", http.StatusForbidden)
		return
	}
	v := h.repoView(m)
	if m.IsCached() {
		if hit, ok := h.remotes.FindCached(m.Type, m.Namespace, m.Name); ok {
			entries, _ := h.remotes.Tree(hit)
			v["files"] = entries
		}
	} else {
		files, _ := h.repos.Files(m.Type, m.Namespace, m.Name)
		v["files"] = files
	}
	api.SendJSON(w, v, http.StatusOK)
}

// DeleteRepository serves DELETE /repositories/{namespace}/{name}.
func (h *Handlers) DeleteRepository(w http.ResponseWriter, r *http.Request) {
	m, err := h.findRepo(r)
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	if u := security.UserFromContext(r.Context()); !u.IsAdmin && len(m.Groups) > 0 && !u.InAnyGroup(m.Groups) {
		api.SendError(w, "this repository is restricted to groups: "+strings.Join(m.Groups, ", "), http.StatusForbidden)
		return
	}
	if m.IsCached() {
		if !security.UserFromContext(r.Context()).IsAdmin {
			api.SendError(w, "only administrators can evict cached repositories", http.StatusForbidden)
			return
		}
		cache, err := h.remotes.Cache(m.Source)
		if err == nil {
			err = cache.Delete(m.Type, m.Namespace, m.Name)
		}
		if err != nil {
			api.SendRepoError(w, err)
			return
		}
		h.logEvent(r, "remote.evict", m.Source+"/"+string(m.Type)+"/"+m.ID, true, "")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err := h.repos.Delete(m.Type, m.Namespace, m.Name); err != nil {
		api.SendRepoError(w, err)
		return
	}
	h.logEvent(r, "repo.delete", string(m.Type)+"/"+m.ID, true, "")
	w.WriteHeader(http.StatusNoContent)
}

// --- blobs -------------------------------------------------------------------

// UploadBlob serves POST /blobs with the raw body, returning its digest.
func (h *Handlers) UploadBlob(w http.ResponseWriter, r *http.Request) {
	oid, size, err := h.blobs.StoreReader(r.Context(), r.Body)
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	api.SendJSON(w, map[string]interface{}{"oid": oid, "size": size}, http.StatusCreated)
}

// GetBlob serves GET /blobs/{hash}.
func (h *Handlers) GetBlob(w http.ResponseWriter, r *http.Request) {
	hash := mux.Vars(r)["hash"]
	f, err := h.blobs.Open(r.Context(), hash)
	if err != nil {
		api.SendError(w, "blob not found", http.StatusNotFound)
		return
	}
	defer f.Close()
	w.Header().Set("ETag", `"`+hash+`"`)
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(w, r, hash, time.Time{}, f)
}

// --- permissions -------------------------------------------------------------

var permissionCatalog = []map[string]string{
	{"id": security.ScopeRead, "name": "Read", "description": "Download files and list repositories"},
	{"id": security.ScopeWrite, "name": "Write", "description": "Create repositories and upload files"},
	{"id": security.ScopeDelete, "name": "Delete", "description": "Delete files and repositories"},
	{"id": security.ScopeAdmin, "name": "Admin", "description": "Manage users, groups and settings"},
}

// ListPermissions serves GET /permissions.
func (h *Handlers) ListPermissions(w http.ResponseWriter, r *http.Request) {
	api.SendJSON(w, map[string]interface{}{"total": len(permissionCatalog), "items": permissionCatalog}, http.StatusOK)
}

// GetPermission serves GET /permissions/{id}.
func (h *Handlers) GetPermission(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	for _, p := range permissionCatalog {
		if p["id"] == id {
			api.SendJSON(w, p, http.StatusOK)
			return
		}
	}
	api.SendError(w, "permission not found", http.StatusNotFound)
}

// --- audit -------------------------------------------------------------------

// GetAuditLogs serves GET /audit with limit, user, action, resource and since filters.
func (h *Handlers) GetAuditLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	filter := audit.Filter{UserID: q.Get("user"), Action: q.Get("action"), Resource: q.Get("resource")}
	if since := q.Get("since"); since != "" {
		if t, err := time.Parse(time.RFC3339, since); err == nil {
			filter.StartTime = t
		}
	}
	if s := q.Get("success"); s != "" {
		b := s == "true"
		filter.Success = &b
	}
	events, err := h.audit.GetLogs(r.Context(), filter, limit)
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	api.SendJSON(w, map[string]interface{}{"total": len(events), "items": events}, http.StatusOK)
}

// GetAuditStats serves GET /audit/stats.
func (h *Handlers) GetAuditStats(w http.ResponseWriter, r *http.Request) {
	stats, err := h.audit.GetStatistics(r.Context())
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	api.SendJSON(w, stats, http.StatusOK)
}

// --- metrics -----------------------------------------------------------------

// GetMetrics serves a JSON summary for the dashboard. Prometheus metrics
// are exposed separately at the root /metrics endpoint.
func (h *Handlers) GetMetrics(w http.ResponseWriter, r *http.Request) {
	stats, err := h.repos.Stats()
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	casBytes, casCount, _ := h.blobs.Usage()
	users, _ := h.security.Store().ListUsers(r.Context())

	now := time.Now().UTC()
	dayAgo, twoDaysAgo, weekAgo, monthAgo := now.Add(-24*time.Hour), now.Add(-48*time.Hour), now.Add(-7*24*time.Hour), now.Add(-30*24*time.Hour)
	events, _ := h.audit.GetLogs(r.Context(), audit.Filter{StartTime: monthAgo}, 100000)
	downloads := map[string]int{}
	uploads := 0
	var recent []map[string]interface{}
	for _, e := range events {
		switch e.Action {
		case "download":
			downloads["total"]++
			if e.Timestamp.After(dayAgo) {
				downloads["today"]++
			} else if e.Timestamp.After(twoDaysAgo) {
				downloads["yesterday"]++
			}
			if e.Timestamp.After(weekAgo) {
				downloads["last7Days"]++
			}
		case "upload", "commit":
			uploads++
		}
		if len(recent) < 20 && e.Action != "download" {
			recent = append(recent, map[string]interface{}{
				"id":        e.ID,
				"type":      e.Action,
				"user":      e.Username,
				"resource":  e.Resource,
				"timestamp": e.Timestamp,
				"details":   e.Details,
				"success":   e.Success,
			})
		}
	}
	activeUsers7, activeUsers30, newUsers7 := 0, 0, 0
	for _, u := range users {
		if u.LastLoginAt.After(weekAgo) {
			activeUsers7++
		}
		if u.LastLoginAt.After(monthAgo) {
			activeUsers30++
		}
		if u.CreatedAt.After(weekAgo) {
			newUsers7++
		}
	}
	var totalBytes int64
	for _, b := range stats.Bytes {
		totalBytes += b
	}
	total := 0
	for _, c := range stats.Repositories {
		total += c
	}
	if recent == nil {
		recent = []map[string]interface{}{}
	}
	api.SendJSON(w, map[string]interface{}{
		"downloads": map[string]interface{}{
			"today":      downloads["today"],
			"yesterday":  downloads["yesterday"],
			"last7Days":  downloads["last7Days"],
			"last30Days": downloads["total"],
			"total":      downloads["total"],
		},
		"uploads": map[string]interface{}{"last30Days": uploads},
		"repositories": map[string]interface{}{
			"total":    total,
			"public":   stats.Public,
			"private":  stats.Private,
			"models":   stats.Repositories[repo.Model],
			"datasets": stats.Repositories[repo.Dataset],
			"spaces":   stats.Repositories[repo.Space],
			"files":    stats.Files,
		},
		"storage": map[string]interface{}{
			"total": totalBytes,
			"used":  casBytes,
			"blobs": casCount,
			"breakdown": map[string]interface{}{
				"models":   stats.Bytes[repo.Model],
				"datasets": stats.Bytes[repo.Dataset],
				"spaces":   stats.Bytes[repo.Space],
				"packages": 0,
				"other":    0,
			},
		},
		"users": map[string]interface{}{
			"total":        len(users),
			"active7Days":  activeUsers7,
			"active30Days": activeUsers30,
			"new7Days":     newUsers7,
		},
		"recentActivity": recent,
		"generatedAt":    now,
	}, http.StatusOK)
}

// --- storage and garbage collection -------------------------------------------

// StorageInfo serves GET /storage: backend, usage, GC schedule and last run.
func (h *Handlers) StorageInfo(w http.ResponseWriter, r *http.Request) {
	bytes, count, err := h.blobs.Usage()
	v := map[string]interface{}{
		"backend": h.blobs.Describe(),
		"blobs":   map[string]interface{}{"count": count, "bytes": bytes},
		"gc": map[string]interface{}{
			"graceSeconds":    int64(h.gcGrace / time.Second),
			"intervalSeconds": int64(h.gcEvery / time.Second),
			"last":            nil,
		},
	}
	if err != nil {
		v["usageError"] = err.Error()
	}
	if h.gc != nil {
		if last := h.gc.Last(); last != nil {
			v["gc"].(map[string]interface{})["last"] = last
		}
	}
	api.SendJSON(w, v, http.StatusOK)
}

// RunGC serves POST /storage/gc?dryRun=true&grace=1h (admin).
func (h *Handlers) RunGC(w http.ResponseWriter, r *http.Request) {
	if h.gc == nil {
		api.SendError(w, "garbage collection is not configured", http.StatusNotImplemented)
		return
	}
	opts := gc.Options{DryRun: r.URL.Query().Get("dryRun") == "true", Grace: h.gcGrace}
	if g := r.URL.Query().Get("grace"); g != "" {
		d, err := time.ParseDuration(g)
		if err != nil || d < 0 {
			api.SendError(w, "grace must be a duration like 24h", http.StatusBadRequest)
			return
		}
		opts.Grace = d
	}
	rep, err := h.gc.Collect(r.Context(), opts)
	if errors.Is(err, gc.ErrRunning) {
		api.SendError(w, err.Error(), http.StatusConflict)
		return
	}
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	h.logEvent(r, "storage.gc", "", true, fmt.Sprintf("dryRun=%v removed=%d freed=%d", rep.DryRun, rep.Removed, rep.BytesFreed))
	api.SendJSON(w, rep, http.StatusOK)
}

// --- settings ----------------------------------------------------------------

// GetSettings serves GET /settings[/{section}].
func (h *Handlers) GetSettings(w http.ResponseWriter, r *http.Request) {
	section := mux.Vars(r)["section"]
	if section == "" {
		section = "general"
	}
	values, ok := h.settings.get(section)
	if !ok {
		api.SendError(w, "unknown settings section", http.StatusNotFound)
		return
	}
	api.SendJSON(w, values, http.StatusOK)
}

// UpdateSettings serves PUT /settings[/{section}].
func (h *Handlers) UpdateSettings(w http.ResponseWriter, r *http.Request) {
	section := mux.Vars(r)["section"]
	if section == "" {
		section = "general"
	}
	if !containsScope(h.settings.sections(), section) {
		api.SendError(w, "unknown settings section", http.StatusNotFound)
		return
	}
	var values map[string]interface{}
	if err := api.DecodeJSON(r, &values); err != nil {
		api.SendError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if section == "general" {
		if raw, ok := values["accentColor"]; ok {
			c, _ := raw.(string)
			if c != "" && !hexColor.MatchString(c) {
				api.SendError(w, "accentColor must be a hex colour like #2563eb", http.StatusBadRequest)
				return
			}
		}
		if raw, ok := values["instanceName"]; ok {
			n, _ := raw.(string)
			if len(strings.TrimSpace(n)) > 60 {
				api.SendError(w, "instanceName must be 60 characters or fewer", http.StatusBadRequest)
				return
			}
		}
		if raw, ok := values["theme"]; ok {
			t, _ := raw.(string)
			if !validTheme(t) {
				api.SendError(w, "theme must be one of "+strings.Join(Themes, ", "), http.StatusBadRequest)
				return
			}
			values["theme"] = t
		}
		if raw, ok := values["backdrop"]; ok {
			b, _ := raw.(string)
			if b != "theme" && b != "none" && b != "custom" {
				api.SendError(w, "backdrop must be theme, none or custom", http.StatusBadRequest)
				return
			}
		}
	}
	saved, err := h.settings.set(section, values)
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	h.logEvent(r, "settings.update", section, true, "")
	api.SendJSON(w, saved, http.StatusOK)
}

// TestWebhook posts a sample payload to the configured (or supplied) webhook URL.
func (h *Handlers) TestWebhook(w http.ResponseWriter, r *http.Request) {
	var body map[string]interface{}
	_ = api.DecodeJSON(r, &body)
	url, _ := body["webhookURL"].(string)
	if url == "" {
		if saved, ok := h.settings.get("notifications"); ok {
			url, _ = saved["webhookURL"].(string)
		}
	}
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		api.SendError(w, "a valid webhookURL is required", http.StatusBadRequest)
		return
	}
	payload, _ := json.Marshal(map[string]interface{}{"event": "test", "source": "ladon", "time": time.Now().UTC()})
	client := certs.Client(10 * time.Second)
	resp, err := client.Post(url, "application/json", bytes.NewReader(payload))
	if err != nil {
		api.SendError(w, "webhook request failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		api.SendError(w, fmt.Sprintf("webhook returned status %d", resp.StatusCode), http.StatusBadGateway)
		return
	}
	api.SendJSON(w, map[string]interface{}{"message": "webhook delivered", "status": resp.StatusCode}, http.StatusOK)
}

// --- branding ----------------------------------------------------------------

var hexColor = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

func (h *Handlers) logoPath() (string, bool) {
	dir := filepath.Join(h.storageDir, "branding")
	for _, ext := range []string{"svg", "png", "jpg", "webp"} {
		p := filepath.Join(dir, "logo."+ext)
		if _, err := os.Stat(p); err == nil {
			return p, true
		}
	}
	return "", false
}

// GetBranding serves the public branding bundle used by the login page and
// the app shell. It never requires authentication.
func (h *Handlers) GetBranding(w http.ResponseWriter, r *http.Request) {
	general, _ := h.settings.get("general")
	name, _ := general["instanceName"].(string)
	if strings.TrimSpace(name) == "" {
		name = "Ladon"
	}
	tagline, _ := general["tagline"].(string)
	accent, _ := general["accentColor"].(string)
	if !hexColor.MatchString(accent) {
		accent = ""
	}
	theme, _ := general["theme"].(string)
	if !validTheme(theme) || theme == "" {
		theme = "default"
	}
	backdrop, _ := general["backdrop"].(string)
	if backdrop != "none" && backdrop != "custom" {
		backdrop = "theme"
	}
	_, hasLogo := h.logoPath()
	v := map[string]interface{}{
		"instanceName": name,
		"tagline":      tagline,
		"accentColor":  accent,
		"theme":        theme,
		"themes":       Themes,
		"backdrop":     backdrop,
		"logoUrl":      nil,
		"backdropUrl":  nil,
	}
	if hasLogo {
		if st, err := os.Stat(func() string { p, _ := h.logoPath(); return p }()); err == nil {
			v["logoUrl"] = fmt.Sprintf("/api/branding/logo?v=%d", st.ModTime().Unix())
		}
	}
	if p, ok := h.backdropPath(); ok {
		if st, err := os.Stat(p); err == nil {
			v["backdropUrl"] = fmt.Sprintf("/api/branding/backdrop?v=%d", st.ModTime().Unix())
		}
	}
	w.Header().Set("Cache-Control", "no-cache")
	api.SendJSON(w, v, http.StatusOK)
}

// Themes lists the selectable UI themes. "default" is the neutral look;
// "junkyard" follows the Junkyard Labs palette; "grid" is the neon look.
var Themes = []string{"default", "junkyard", "grid"}

func validTheme(t string) bool {
	if t == "" {
		return true
	}
	for _, v := range Themes {
		if v == t {
			return true
		}
	}
	return false
}

var backdropTypes = map[string]string{"image/png": "png", "image/jpeg": "jpg", "image/webp": "webp"}

func (h *Handlers) backdropPath() (string, bool) {
	dir := filepath.Join(h.storageDir, "branding")
	for _, ext := range []string{"jpg", "png", "webp"} {
		p := filepath.Join(dir, "backdrop."+ext)
		if _, err := os.Stat(p); err == nil {
			return p, true
		}
	}
	return "", false
}

// GetBackdrop serves the uploaded backdrop image.
func (h *Handlers) GetBackdrop(w http.ResponseWriter, r *http.Request) {
	p, ok := h.backdropPath()
	if !ok {
		api.SendError(w, "no backdrop uploaded", http.StatusNotFound)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=3600")
	http.ServeFile(w, r, p)
}

// PutBackdrop stores a background image (png, jpeg or webp, max 8 MiB)
// shown behind the sign-in page and faintly behind the app.
func (h *Handlers) PutBackdrop(w http.ResponseWriter, r *http.Request) {
	ct := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
	ext, ok := backdropTypes[ct]
	if !ok {
		api.SendError(w, "backdrop must be image/png, image/jpeg or image/webp", http.StatusUnsupportedMediaType)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<20))
	if err != nil {
		api.SendError(w, "backdrop must be 8 MiB or smaller", http.StatusRequestEntityTooLarge)
		return
	}
	if len(data) == 0 {
		api.SendError(w, "empty body", http.StatusBadRequest)
		return
	}
	if sniffed := http.DetectContentType(data); sniffed != ct {
		api.SendError(w, "file content does not match "+ct, http.StatusBadRequest)
		return
	}
	dir := filepath.Join(h.storageDir, "branding")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		api.SendRepoError(w, err)
		return
	}
	for e := range backdropTypes {
		os.Remove(filepath.Join(dir, "backdrop."+backdropTypes[e]))
	}
	if err := os.WriteFile(filepath.Join(dir, "backdrop."+ext), data, 0o644); err != nil {
		api.SendRepoError(w, err)
		return
	}
	h.logEvent(r, "branding.backdrop", ext, true, fmt.Sprintf("%d bytes", len(data)))
	h.GetBranding(w, r)
}

// DeleteBackdrop removes the backdrop image.
func (h *Handlers) DeleteBackdrop(w http.ResponseWriter, r *http.Request) {
	if p, ok := h.backdropPath(); ok {
		os.Remove(p)
	}
	h.logEvent(r, "branding.backdrop", "removed", true, "")
	h.GetBranding(w, r)
}

// GetLogo serves the uploaded logo.
func (h *Handlers) GetLogo(w http.ResponseWriter, r *http.Request) {
	p, ok := h.logoPath()
	if !ok {
		api.SendError(w, "no logo uploaded", http.StatusNotFound)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=3600")
	http.ServeFile(w, r, p)
}

var logoTypes = map[string]string{
	"image/svg+xml": "svg",
	"image/png":     "png",
	"image/jpeg":    "jpg",
	"image/webp":    "webp",
}

// PutLogo stores a new logo (raw image body, max 1 MiB; svg, png, jpeg, webp).
func (h *Handlers) PutLogo(w http.ResponseWriter, r *http.Request) {
	ct := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
	ext, ok := logoTypes[ct]
	if !ok {
		api.SendError(w, "logo must be image/svg+xml, image/png, image/jpeg or image/webp", http.StatusUnsupportedMediaType)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		api.SendError(w, "logo must be 1 MiB or smaller", http.StatusRequestEntityTooLarge)
		return
	}
	if len(data) == 0 {
		api.SendError(w, "empty body", http.StatusBadRequest)
		return
	}
	if ext != "svg" {
		if _, format, err := image.DecodeConfig(bytes.NewReader(data)); err != nil || (format != "png" && format != "jpeg" && format != "webp") {
			if ext == "webp" && err != nil {
				// webp decoding is not built in; trust the declared type after a magic check.
				if !bytes.HasPrefix(data, []byte("RIFF")) {
					api.SendError(w, "body is not a valid webp image", http.StatusBadRequest)
					return
				}
			} else if err != nil {
				api.SendError(w, "body is not a valid image", http.StatusBadRequest)
				return
			}
		}
	} else if !bytes.Contains(bytes.ToLower(data[:min(len(data), 4096)]), []byte("<svg")) || bytes.Contains(bytes.ToLower(data), []byte("<script")) {
		api.SendError(w, "svg must contain an <svg> element and no scripts", http.StatusBadRequest)
		return
	}
	dir := filepath.Join(h.storageDir, "branding")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		api.SendRepoError(w, err)
		return
	}
	if old, ok := h.logoPath(); ok {
		os.Remove(old)
	}
	if err := os.WriteFile(filepath.Join(dir, "logo."+ext), data, 0o644); err != nil {
		api.SendRepoError(w, err)
		return
	}
	h.logEvent(r, "branding.logo", ext, true, "")
	h.GetBranding(w, r)
}

// DeleteLogo removes the uploaded logo.
func (h *Handlers) DeleteLogo(w http.ResponseWriter, r *http.Request) {
	if p, ok := h.logoPath(); ok {
		os.Remove(p)
	}
	h.logEvent(r, "branding.logo", "removed", true, "")
	h.GetBranding(w, r)
}

// TestEmail is not implemented: the server has no SMTP client yet.
func (h *Handlers) TestEmail(w http.ResponseWriter, r *http.Request) {
	api.SendError(w, "email delivery is not implemented in this version", http.StatusNotImplemented)
}

// --- remotes -----------------------------------------------------------------

func (h *Handlers) remoteView(c remote.Config) map[string]interface{} {
	v := c.Public()
	if h.syncer != nil {
		v["sync"] = h.syncer.Status(c.Name)
	}
	if c.Kind() == remote.TypePyPI {
		if h.pypiStats != nil {
			projects, files, bytes := h.pypiStats(c.Name)
			v["cache"] = map[string]interface{}{"repositories": projects, "files": files, "bytes": bytes}
		}
		return v
	}
	if c.Kind() == remote.TypeAPT {
		if h.aptStats != nil {
			files, bytes := h.aptStats(c.Name)
			v["cache"] = map[string]interface{}{"repositories": 0, "files": files, "bytes": bytes}
		}
		return v
	}
	if st, err := h.remotes.Stats(c.Name); err == nil {
		v["cache"] = st
	}
	return v
}

func sendRemoteError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, remote.ErrNotFound):
		api.SendError(w, err.Error(), http.StatusNotFound)
	case errors.Is(err, remote.ErrExists):
		api.SendError(w, err.Error(), http.StatusConflict)
	case errors.Is(err, remote.ErrInvalidName), errors.Is(err, remote.ErrInvalidURL), errors.Is(err, remote.ErrInvalidType), errors.Is(err, remote.ErrInvalidSync), errors.Is(err, remote.ErrInvalidMirror):
		api.SendError(w, err.Error(), http.StatusBadRequest)
	default:
		api.SendRepoError(w, err)
	}
}

// ListRemotes serves GET /remotes.
func (h *Handlers) ListRemotes(w http.ResponseWriter, r *http.Request) {
	list := h.remotes.Store().List()
	out := make([]map[string]interface{}, 0, len(list))
	for _, c := range list {
		out = append(out, h.remoteView(c))
	}
	api.SendJSON(w, map[string]interface{}{"total": len(out), "items": out}, http.StatusOK)
}

// GetRemote serves GET /remotes/{name}.
func (h *Handlers) GetRemote(w http.ResponseWriter, r *http.Request) {
	c, err := h.remotes.Store().Get(mux.Vars(r)["name"])
	if err != nil {
		sendRemoteError(w, err)
		return
	}
	api.SendJSON(w, h.remoteView(c), http.StatusOK)
}

type remoteRequest struct {
	Name         string  `json:"name"`
	Type         string  `json:"type"`
	URL          string  `json:"url"`
	Token        string  `json:"token"`
	Enabled      *bool   `json:"enabled"`
	Offline      *bool   `json:"offline"`
	Description  string  `json:"description"`
	MetadataTTL  float64 `json:"metadataTTL"`
	Priority     int     `json:"priority"`
	SyncInterval *int    `json:"syncInterval"`
	SyncPrefetch *bool   `json:"syncPrefetch"`
	// Mirror configures an APT remote as a full mirror; an object with no
	// suites switches mirroring off.
	Mirror *remote.APTMirror `json:"mirror"`
}

func applyMirror(c *remote.Config, m *remote.APTMirror) {
	if m == nil {
		return
	}
	if len(m.Suites) == 0 {
		c.Mirror = nil
		return
	}
	c.Mirror = m
}

// CreateRemote serves POST /remotes.
func (h *Handlers) CreateRemote(w http.ResponseWriter, r *http.Request) {
	var req remoteRequest
	if err := api.DecodeJSON(r, &req); err != nil {
		api.SendError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	c := remote.Config{Name: req.Name, Type: req.Type, URL: req.URL, Token: req.Token, Enabled: true, Description: req.Description, MetadataTTL: int(req.MetadataTTL), Priority: req.Priority}
	if req.Enabled != nil {
		c.Enabled = *req.Enabled
	}
	if req.Offline != nil {
		c.Offline = *req.Offline
	}
	if req.SyncInterval != nil {
		c.SyncInterval = *req.SyncInterval
	}
	if req.SyncPrefetch != nil {
		c.SyncPrefetch = *req.SyncPrefetch
	}
	applyMirror(&c, req.Mirror)
	if h.nameTaken != nil && h.nameTaken(strings.TrimSpace(req.Name)) {
		api.SendError(w, "that name is already used by an APT repository", http.StatusConflict)
		return
	}
	created, err := h.remotes.Store().Create(c)
	if err != nil {
		sendRemoteError(w, err)
		return
	}
	h.logEvent(r, "remote.create", created.Name, true, created.URL)
	api.SendJSON(w, h.remoteView(created), http.StatusCreated)
}

// UpdateRemote serves PUT /remotes/{name}. An empty token keeps the old one.
func (h *Handlers) UpdateRemote(w http.ResponseWriter, r *http.Request) {
	name := mux.Vars(r)["name"]
	cur, err := h.remotes.Store().Get(name)
	if err != nil {
		sendRemoteError(w, err)
		return
	}
	var req remoteRequest
	if err := api.DecodeJSON(r, &req); err != nil {
		api.SendError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	c := cur
	if req.URL != "" {
		c.URL = req.URL
	}
	c.Token = req.Token // empty keeps the old one (handled by the store)
	if req.Enabled != nil {
		c.Enabled = *req.Enabled
	}
	if req.Offline != nil {
		c.Offline = *req.Offline
	}
	c.Description = req.Description
	if req.MetadataTTL > 0 {
		c.MetadataTTL = int(req.MetadataTTL)
	}
	c.Priority = req.Priority
	if req.SyncInterval != nil {
		c.SyncInterval = *req.SyncInterval
	}
	if req.SyncPrefetch != nil {
		c.SyncPrefetch = *req.SyncPrefetch
	}
	applyMirror(&c, req.Mirror)
	updated, err := h.remotes.Store().Update(name, c)
	if err != nil {
		sendRemoteError(w, err)
		return
	}
	h.logEvent(r, "remote.update", name, true, "")
	api.SendJSON(w, h.remoteView(updated), http.StatusOK)
}

// DeleteRemote serves DELETE /remotes/{name}: config and cache are removed.
func (h *Handlers) DeleteRemote(w http.ResponseWriter, r *http.Request) {
	name := mux.Vars(r)["name"]
	if err := h.remotes.Store().Delete(name); err != nil {
		sendRemoteError(w, err)
		return
	}
	_ = h.remotes.Purge(name)
	h.logEvent(r, "remote.delete", name, true, "")
	w.WriteHeader(http.StatusNoContent)
}

// PurgeRemote serves DELETE /remotes/{name}/cache.
func (h *Handlers) PurgeRemote(w http.ResponseWriter, r *http.Request) {
	name := mux.Vars(r)["name"]
	if _, err := h.remotes.Store().Get(name); err != nil {
		sendRemoteError(w, err)
		return
	}
	if err := h.remotes.Purge(name); err != nil {
		api.SendRepoError(w, err)
		return
	}
	h.logEvent(r, "remote.purge", name, true, "")
	api.SendJSON(w, map[string]string{"message": "cache purged"}, http.StatusOK)
}

// Certificates serves GET /system/certificates: the outbound trust store.
func (h *Handlers) Certificates(w http.ResponseWriter, r *http.Request) {
	st := certs.Current()
	if st.Certificates == nil {
		st.Certificates = []certs.Info{}
	}
	if st.Sources == nil {
		st.Sources = []string{}
	}
	api.SendJSON(w, st, http.StatusOK)
}

// SyncRemote serves POST /remotes/{name}/sync: refresh the cache now.
func (h *Handlers) SyncRemote(w http.ResponseWriter, r *http.Request) {
	name := mux.Vars(r)["name"]
	if h.syncer == nil {
		api.SendError(w, "sync is not available", http.StatusNotImplemented)
		return
	}
	rep, err := h.syncer.Start(name, "manual")
	if err != nil {
		switch {
		case errors.Is(err, remote.ErrNotFound):
			api.SendError(w, err.Error(), http.StatusNotFound)
		case errors.Is(err, remotesync.ErrRunning):
			api.SendError(w, err.Error(), http.StatusConflict)
		default:
			api.SendError(w, err.Error(), http.StatusBadRequest)
		}
		return
	}
	h.logEvent(r, "remote.sync", name, true, "manual")
	api.SendJSON(w, rep, http.StatusAccepted)
}

// SyncStatus serves GET /remotes/{name}/sync.
func (h *Handlers) SyncStatus(w http.ResponseWriter, r *http.Request) {
	name := mux.Vars(r)["name"]
	if _, err := h.remotes.Store().Get(name); err != nil {
		sendRemoteError(w, err)
		return
	}
	if h.syncer == nil {
		api.SendError(w, "sync is not available", http.StatusNotImplemented)
		return
	}
	api.SendJSON(w, h.syncer.Status(name), http.StatusOK)
}

// ListRemoteRepositories serves GET /remotes/{name}/repositories.
func (h *Handlers) ListRemoteRepositories(w http.ResponseWriter, r *http.Request) {
	name := mux.Vars(r)["name"]
	if _, err := h.remotes.Store().Get(name); err != nil {
		sendRemoteError(w, err)
		return
	}
	out := make([]map[string]interface{}, 0)
	for _, hit := range h.remotes.Cached() {
		if hit.Remote.Name == name {
			out = append(out, h.repoView(hit.Meta))
		}
	}
	api.SendJSON(w, map[string]interface{}{"total": len(out), "items": out}, http.StatusOK)
}
