package huggingface

import (
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/gorilla/mux"
	"ladon/internal/api"
	"ladon/internal/remote"
	"ladon/internal/repo"
	"ladon/internal/security"
)

// typedHandler binds handlers to one repository type so the same code
// serves /api/models, /api/datasets and /api/spaces.
type typedHandler struct {
	h *Layer
	t repo.Type
}

func (h *Layer) typed(t repo.Type) *typedHandler { return &typedHandler{h: h, t: t} }

type sibling struct {
	Rfilename string      `json:"rfilename"`
	Size      int64       `json:"size"`
	BlobID    string      `json:"blobId"`
	LFS       *siblingLFS `json:"lfs,omitempty"`
}

// siblingLFS matches huggingface_hub's BlobLfsInfo parsing.
type siblingLFS struct {
	Oid         string `json:"oid"`
	Sha256      string `json:"sha256"`
	Size        int64  `json:"size"`
	PointerSize int    `json:"pointerSize"`
}

// repoView renders metadata in the shape huggingface_hub parses. When files
// is non-nil a "siblings" list is included.
func (h *Layer) repoView(m *repo.Meta, files []repo.FileInfo) map[string]interface{} {
	v := map[string]interface{}{
		"id":           m.ID,
		"_id":          m.ID,
		"name":         m.Name,
		"namespace":    m.Namespace,
		"author":       m.Namespace,
		"type":         string(m.Type),
		"private":      m.Private,
		"visibility":   map[bool]string{true: "private", false: "public"}[m.Private],
		"groups":       m.Groups,
		"sha":          m.Sha,
		"createdAt":    m.CreatedAt,
		"lastModified": m.LastModified,
		"description":  m.Description,
		"downloads":    0,
		"likes":        0,
		"tags":         []string{},
		"gated":        false,
		"disabled":     false,
	}
	if m.Type == repo.Model {
		v["modelId"] = m.ID
	}
	if m.IsCached() {
		v["source"] = m.Source
		v["cached"] = true
		v["syncedAt"] = m.SyncedAt
		sibs := make([]sibling, 0, len(m.UpstreamFiles))
		var total int64
		for _, f := range m.UpstreamFiles {
			s := sibling{Rfilename: f.Path, Size: f.Size, BlobID: f.Sha256}
			if f.Sha256 != "" {
				s.LFS = &siblingLFS{Oid: f.Sha256, Sha256: f.Sha256, Size: f.Size, PointerSize: 134}
			}
			sibs = append(sibs, s)
			total += f.Size
		}
		v["siblings"] = sibs
		v["fileCount"] = len(sibs)
		v["usedStorage"] = total
		return v
	}
	if files != nil {
		sibs := make([]sibling, 0, len(files))
		var total int64
		for _, f := range files {
			s := sibling{Rfilename: f.Path, Size: f.Size, BlobID: f.Sha256}
			if f.Size > h.repos.LFSThreshold() {
				s.LFS = &siblingLFS{Oid: f.Sha256, Sha256: f.Sha256, Size: f.Size, PointerSize: 134}
			}
			sibs = append(sibs, s)
			total += f.Size
		}
		v["siblings"] = sibs
		v["fileCount"] = len(files)
		v["usedStorage"] = total
	}
	return v
}

func (h *Layer) requireRead(w http.ResponseWriter, r *http.Request, m *repo.Meta) bool {
	return h.requireRepo(w, r, m.Type, m.Namespace, m.Name, security.ScopeRead) != nil
}

// filterRepos applies search, author and visibility filters to a list.
func (h *Layer) filterRepos(r *http.Request, repos []*repo.Meta) []*repo.Meta {
	q := strings.ToLower(r.URL.Query().Get("search"))
	if q == "" {
		q = strings.ToLower(r.URL.Query().Get("q"))
	}
	author := r.URL.Query().Get("author")
	out := make([]*repo.Meta, 0, len(repos))
	for _, m := range repos {
		if author != "" && m.Namespace != author {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(m.ID), q) && !strings.Contains(strings.ToLower(m.Description), q) {
			continue
		}
		if !h.canRead(r, m) {
			continue
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastModified.After(out[j].LastModified) })
	if limit, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && limit > 0 && limit < len(out) {
		out = out[:limit]
	}
	return out
}

// resolveRepo finds the repository locally or through a remote. Under a
// /remotes/{remote} prefix only that remote is consulted. It writes the
// error response and returns ok=false when the caller may not proceed.
func (t *typedHandler) resolveRepo(w http.ResponseWriter, r *http.Request) (local *repo.Meta, hit *remote.Hit, ok bool) {
	vars := mux.Vars(r)
	ns, name, remoteName := vars["namespace"], vars["repo"], vars["remote"]
	if remoteName == "" {
		m, err := t.h.repos.Get(t.t, ns, name)
		if err == nil {
			if t.h.requireRepo(w, r, t.t, ns, name, security.ScopeRead) == nil {
				return nil, nil, false
			}
			return m, nil, true
		}
		if !errors.Is(err, repo.ErrNotFound) {
			api.SendRepoError(w, err)
			return nil, nil, false
		}
	}
	if t.h.remotes == nil {
		api.SendError(w, "repository not found", http.StatusNotFound)
		return nil, nil, false
	}
	// Remote content is public upstream data: anonymous reads follow policy.
	if !t.h.security.Authorize(r.Context(), security.UserFromContext(r.Context()), security.ScopeRead) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="ladon"`)
		api.SendError(w, "authentication required", http.StatusUnauthorized)
		return nil, nil, false
	}
	hit, err := t.h.remotes.Lookup(r.Context(), remoteName, t.t, ns, name)
	switch {
	case err == nil:
		return nil, hit, true
	case errors.Is(err, remote.ErrNotFound):
		api.SendError(w, "remote "+remoteName+" not found", http.StatusNotFound)
	case errors.Is(err, remote.ErrUpstream):
		api.SendError(w, err.Error(), http.StatusBadGateway)
	default:
		api.SendError(w, "repository not found", http.StatusNotFound)
	}
	return nil, nil, false
}

func (t *typedHandler) checkRevision(w http.ResponseWriter, local *repo.Meta, hit *remote.Hit, rev string) bool {
	if rev == "" {
		return true
	}
	if local != nil {
		if err := t.h.repos.ResolveRevision(local, rev); err != nil {
			api.SendRepoError(w, err)
			return false
		}
		return true
	}
	if rev == repo.DefaultBranch || rev == hit.Meta.UpstreamSha || rev == hit.Meta.Sha {
		return true
	}
	api.SendError(w, "revision not found (only main is cached)", http.StatusNotFound)
	return false
}

// List serves GET /api/{type}s as a JSON array. Cached remote repositories
// are included; under /remotes/{remote} only that remote's cache is listed.
func (t *typedHandler) List(w http.ResponseWriter, r *http.Request) {
	remoteName := mux.Vars(r)["remote"]
	var repos []*repo.Meta
	if remoteName == "" {
		local, err := t.h.repos.List(t.t)
		if err != nil {
			api.SendRepoError(w, err)
			return
		}
		repos = local
	}
	if t.h.remotes != nil {
		for _, hit := range t.h.remotes.Cached() {
			if hit.Meta.Type == t.t && (remoteName == "" || hit.Remote.Name == remoteName) {
				repos = append(repos, hit.Meta)
			}
		}
	}
	full := r.URL.Query().Get("full") == "true" || r.URL.Query().Get("expand") != ""
	out := make([]map[string]interface{}, 0)
	for _, m := range t.h.filterRepos(r, repos) {
		var files []repo.FileInfo
		if full && !m.IsCached() {
			files, _ = t.h.repos.Files(m.Type, m.Namespace, m.Name)
			if files == nil {
				files = []repo.FileInfo{}
			}
		}
		out = append(out, t.h.repoView(m, files))
	}
	api.SendJSON(w, out, http.StatusOK)
}

// SearchAll serves GET /api/search across every repository type.
func (h *Layer) SearchAll(w http.ResponseWriter, r *http.Request) {
	repos, err := h.repos.List("")
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	if h.remotes != nil {
		for _, hit := range h.remotes.Cached() {
			repos = append(repos, hit.Meta)
		}
	}
	filtered := h.filterRepos(r, repos)
	out := make([]map[string]interface{}, 0, len(filtered))
	for _, m := range filtered {
		out = append(out, h.repoView(m, nil))
	}
	api.SendJSON(w, map[string]interface{}{"total": len(out), "items": out}, http.StatusOK)
}

// Info serves repository metadata including siblings.
func (t *typedHandler) Info(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	m, hit, ok := t.resolveRepo(w, r)
	if !ok {
		return
	}
	if !t.checkRevision(w, m, hit, vars["rev"]) {
		return
	}
	if hit != nil {
		api.SendJSON(w, t.h.repoView(hit.Meta, nil), http.StatusOK)
		return
	}
	files, err := t.h.repos.Files(t.t, m.Namespace, m.Name)
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	if files == nil {
		files = []repo.FileInfo{}
	}
	api.SendJSON(w, t.h.repoView(m, files), http.StatusOK)
}

type createRepoRequest struct {
	Name         string `json:"name"`
	Organization string `json:"organization"`
	Type         string `json:"type"`
	Private      bool   `json:"private"`
	Visibility   string `json:"visibility"` // newer clients send "public"/"private"
	Description  string `json:"description"`
}

func (c *createRepoRequest) isPrivate() bool {
	return c.Private || strings.EqualFold(c.Visibility, "private")
}

func (h *Layer) create(w http.ResponseWriter, r *http.Request, t repo.Type, req createRepoRequest) (*repo.Meta, bool) {
	ns, name := req.Organization, strings.TrimSpace(req.Name)
	if i := strings.Index(name, "/"); i >= 0 {
		ns, name = name[:i], name[i+1:]
	}
	if ns == "" {
		if u := security.UserFromContext(r.Context()); u != nil {
			ns = u.Username
		}
	}
	if name == "" {
		api.SendError(w, "repository name is required", http.StatusBadRequest)
		return nil, false
	}
	m, err := h.repos.Create(t, ns, name, req.isPrivate())
	if errors.Is(err, repo.ErrExists) {
		// huggingface_hub reads "url" from the 409 body when exist_ok=True.
		existing, _ := h.repos.Get(t, ns, name)
		v := h.createdView(r, existing)
		v["error"] = "repository already exists"
		api.SendJSON(w, v, http.StatusConflict)
		return nil, false
	}
	if err != nil {
		h.logEvent(r, "repo.create", string(t)+"/"+ns+"/"+name, false, err.Error())
		api.SendRepoError(w, err)
		return nil, false
	}
	if req.Description != "" {
		m, _ = h.repos.Update(t, ns, name, nil, &req.Description)
	}
	h.recordOp("create", t)
	h.logEvent(r, "repo.create", string(t)+"/"+m.ID, true, "")
	return m, true
}

func (h *Layer) createdView(r *http.Request, m *repo.Meta) map[string]interface{} {
	v := h.repoView(m, nil)
	prefix := ""
	if m.Type != repo.Model {
		prefix = "/" + m.Type.Plural()
	}
	v["url"] = h.baseURL(r) + prefix + "/" + m.ID
	v["repo_id"] = m.ID
	return v
}

// CreateRepo serves POST /api/repos/create (huggingface_hub create_repo).
func (h *Layer) CreateRepo(w http.ResponseWriter, r *http.Request) {
	var req createRepoRequest
	if err := api.DecodeJSON(r, &req); err != nil {
		api.SendError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	t, err := repo.ParseType(req.Type)
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	m, ok := h.create(w, r, t, req)
	if !ok {
		return
	}
	api.SendJSON(w, h.createdView(r, m), http.StatusOK)
}

// CreateLegacy serves POST /api/{type}s/{namespace}/{repo}.
func (t *typedHandler) CreateLegacy(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	req := createRepoRequest{Name: vars["repo"], Organization: vars["namespace"]}
	if r.ContentLength != 0 {
		var body struct {
			Private     bool   `json:"private"`
			Description string `json:"description"`
		}
		if err := api.DecodeJSON(r, &body); err == nil {
			req.Private = body.Private
			req.Description = body.Description
		}
	}
	m, ok := t.h.create(w, r, t.t, req)
	if !ok {
		return
	}
	api.SendJSON(w, t.h.createdView(r, m), http.StatusCreated)
}

// UpdateSettings serves PUT /api/{type}s/{ns}/{repo}/settings.
func (t *typedHandler) UpdateSettings(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	var body struct {
		Private     *bool   `json:"private"`
		Visibility  *string `json:"visibility"`
		Description *string `json:"description"`
	}
	if err := api.DecodeJSON(r, &body); err != nil {
		api.SendError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	private := body.Private
	if body.Visibility != nil {
		p := strings.EqualFold(*body.Visibility, "private")
		private = &p
	}
	if t.h.requireRepo(w, r, t.t, vars["namespace"], vars["repo"], security.ScopeWrite) == nil {
		return
	}
	m, err := t.h.repos.Update(t.t, vars["namespace"], vars["repo"], private, body.Description)
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	visibility := "public"
	if m.Private {
		visibility = "private"
	}
	t.h.logEvent(r, "repo.update", string(t.t)+"/"+m.ID, true, "visibility="+visibility)
	api.SendJSON(w, map[string]interface{}{"private": m.Private, "visibility": visibility, "description": m.Description}, http.StatusOK)
}

func (h *Layer) deleteRepo(w http.ResponseWriter, r *http.Request, t repo.Type, ns, name string) {
	if h.requireRepo(w, r, t, ns, name, security.ScopeDelete) == nil {
		return
	}
	if err := h.repos.Delete(t, ns, name); err != nil {
		h.logEvent(r, "repo.delete", string(t)+"/"+ns+"/"+name, false, err.Error())
		api.SendRepoError(w, err)
		return
	}
	h.recordOp("delete", t)
	h.logEvent(r, "repo.delete", string(t)+"/"+ns+"/"+name, true, "")
	w.WriteHeader(http.StatusNoContent)
}

// DeleteRepoByBody serves DELETE /api/repos/delete (huggingface_hub delete_repo).
func (h *Layer) DeleteRepoByBody(w http.ResponseWriter, r *http.Request) {
	var req createRepoRequest
	if err := api.DecodeJSON(r, &req); err != nil {
		api.SendError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	t, err := repo.ParseType(req.Type)
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	ns, name := req.Organization, req.Name
	if i := strings.Index(name, "/"); i >= 0 {
		ns, name = name[:i], name[i+1:]
	}
	if ns == "" {
		if u := security.UserFromContext(r.Context()); u != nil {
			ns = u.Username
		}
	}
	h.deleteRepo(w, r, t, ns, name)
}

// DeleteRepoByPath serves DELETE /api/repos/{type}/{namespace}/{repo}.
func (h *Layer) DeleteRepoByPath(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	t, err := repo.ParseType(vars["type"])
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	h.deleteRepo(w, r, t, vars["namespace"], vars["repo"])
}

// Tree serves GET /api/{type}s/{ns}/{repo}/tree/{rev}[/{path}].
func (t *typedHandler) Tree(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	m, hit, ok := t.resolveRepo(w, r)
	if !ok {
		return
	}
	if !t.checkRevision(w, m, hit, vars["rev"]) {
		return
	}
	if hit != nil {
		entries, err := t.h.remotes.Tree(hit)
		if err != nil {
			api.SendRepoError(w, err)
			return
		}
		if sub := vars["path"]; sub != "" {
			filtered := entries[:0]
			for _, e := range entries {
				if strings.HasPrefix(e.Path, strings.TrimSuffix(sub, "/")+"/") {
					filtered = append(filtered, e)
				}
			}
			entries = filtered
		}
		api.SendJSON(w, entries, http.StatusOK)
		return
	}
	recursive := r.URL.Query().Get("recursive") == "true" || r.URL.Query().Get("recursive") == "1"
	entries, err := t.h.repos.Tree(t.t, m.Namespace, m.Name, vars["rev"], vars["path"], recursive)
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	api.SendJSON(w, entries, http.StatusOK)
}
