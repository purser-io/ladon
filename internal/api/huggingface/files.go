package huggingface

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/mux"
	"ladon/internal/api"
	"ladon/internal/remote"
	"ladon/internal/repo"
	"ladon/internal/security"
)

// Resolve serves GET/HEAD .../resolve/{rev}/{path} with the headers
// huggingface_hub uses for caching: ETag, X-Repo-Commit and Content-Length.
func (t *typedHandler) Resolve(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	m, hit, ok := t.resolveRepo(w, r)
	if !ok {
		return
	}
	if !t.checkRevision(w, m, hit, vars["rev"]) {
		return
	}
	if hit != nil {
		t.serveRemote(w, r, hit, vars["path"])
		return
	}
	f, m, info, err := t.h.repos.Open(r.Context(), t.t, m.Namespace, m.Name, vars["rev"], vars["path"])
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	defer f.Close()

	etag := `"` + info.Sha256 + `"`
	w.Header().Set("ETag", etag)
	w.Header().Set("X-Repo-Commit", m.Sha)
	w.Header().Set("X-Linked-Etag", etag)
	w.Header().Set("X-Linked-Size", strconv.FormatInt(info.Size, 10))
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("Content-Type", contentType(info.Path))
	if r.URL.Query().Get("download") == "true" {
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", path.Base(info.Path)))
	}
	http.ServeContent(w, r, path.Base(info.Path), info.ModTime, f)
	if r.Method == http.MethodGet {
		t.h.recordOp("download", t.t)
		if t.h.metrics != nil {
			t.h.metrics.AddDownloadBytes(info.Size)
		}
		t.h.logEvent(r, "download", string(t.t)+"/"+m.ID+"/"+info.Path, true, "")
	}
}

// serveRemote answers resolve requests for repositories cached from a remote.
func (t *typedHandler) serveRemote(w http.ResponseWriter, r *http.Request, hit *remote.Hit, path string) {
	if r.Method == http.MethodHead {
		head, err := t.h.remotes.Head(r.Context(), hit, path)
		if err != nil {
			sendRemoteError(w, err)
			return
		}
		w.Header().Set("ETag", head.ETag)
		w.Header().Set("X-Linked-Etag", head.ETag)
		w.Header().Set("X-Repo-Commit", hit.Meta.UpstreamSha)
		w.Header().Set("Content-Length", strconv.FormatInt(head.Size, 10))
		w.Header().Set("X-Linked-Size", strconv.FormatInt(head.Size, 10))
		w.Header().Set("Content-Type", contentType(path))
		w.Header().Set("Accept-Ranges", "bytes")
		w.Header().Set("X-Cache", map[bool]string{true: "HIT", false: "MISS"}[head.Cached])
		w.WriteHeader(http.StatusOK)
		return
	}
	if err := t.h.remotes.Serve(r.Context(), w, r, hit, path); err != nil {
		sendRemoteError(w, err)
		return
	}
	t.h.recordOp("download", t.t)
	t.h.logEvent(r, "download", string(t.t)+"/"+hit.Meta.ID+"/"+path, true, "via remote "+hit.Remote.Name)
}

func sendRemoteError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, remote.ErrUpstream):
		api.SendError(w, err.Error(), http.StatusBadGateway)
	default:
		api.SendRepoError(w, err)
	}
}

func contentType(p string) string {
	if ct := mime.TypeByExtension(path.Ext(p)); ct != "" {
		return ct
	}
	return "application/octet-stream"
}

// DirectUpload serves POST /api/upload/{type}/{ns}/{repo}/{path} with the
// raw file as the request body. The repository is created if missing.
func (h *Layer) DirectUpload(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	t, err := repo.ParseType(vars["type"])
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	ns, name, p := vars["namespace"], vars["repo"], vars["path"]
	if _, err := h.repos.Get(t, ns, name); errors.Is(err, repo.ErrNotFound) {
		if _, err := h.repos.Create(t, ns, name, false); err != nil {
			api.SendRepoError(w, err)
			return
		}
		h.recordOp("create", t)
	} else if err != nil {
		api.SendRepoError(w, err)
		return
	}
	if h.requireRepo(w, r, t, ns, name, security.ScopeWrite) == nil {
		return
	}
	m, info, err := h.repos.WriteFile(r.Context(), t, ns, name, p, r.Body)
	if err != nil {
		h.logEvent(r, "upload", string(t)+"/"+ns+"/"+name+"/"+p, false, err.Error())
		api.SendRepoError(w, err)
		return
	}
	h.recordOp("upload", t)
	if h.metrics != nil {
		h.metrics.AddUploadBytes(info.Size)
	}
	h.logEvent(r, "upload", string(t)+"/"+m.ID+"/"+info.Path, true, "")
	w.Header().Set("ETag", `"`+info.Sha256+`"`)
	api.SendJSON(w, map[string]interface{}{
		"oid":    info.Sha256,
		"path":   info.Path,
		"size":   info.Size,
		"commit": m.Sha,
	}, http.StatusCreated)
}

// DeleteFile serves DELETE /api/{type}s/{ns}/{repo}/files/{path}.
func (t *typedHandler) DeleteFile(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	if t.h.requireRepo(w, r, t.t, vars["namespace"], vars["repo"], security.ScopeDelete) == nil {
		return
	}
	m, _, err := t.h.repos.Apply(r.Context(), t.t, vars["namespace"], vars["repo"], []repo.Op{{Kind: repo.OpDeleteFile, Path: vars["path"]}})
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	t.h.logEvent(r, "file.delete", string(t.t)+"/"+m.ID+"/"+vars["path"], true, "")
	api.SendJSON(w, map[string]interface{}{"commit": m.Sha}, http.StatusOK)
}

type preuploadRequest struct {
	Files []struct {
		Path   string `json:"path"`
		Size   int64  `json:"size"`
		Sample string `json:"sample"`
	} `json:"files"`
}

// Preupload tells the client which files must go through LFS.
func (t *typedHandler) Preupload(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	if t.h.requireRepo(w, r, t.t, vars["namespace"], vars["repo"], security.ScopeWrite) == nil {
		return
	}
	var req preuploadRequest
	if err := api.DecodeJSON(r, &req); err != nil {
		api.SendError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	files := make([]map[string]interface{}, 0, len(req.Files))
	for _, f := range req.Files {
		mode := "regular"
		if f.Size > t.h.repos.LFSThreshold() {
			mode = "lfs"
		} else if sample, err := base64.StdEncoding.DecodeString(f.Sample); err == nil && bytes.IndexByte(sample, 0) >= 0 {
			mode = "lfs"
		}
		files = append(files, map[string]interface{}{
			"path":         f.Path,
			"uploadMode":   mode,
			"shouldIgnore": false,
		})
	}
	api.SendJSON(w, map[string]interface{}{"files": files}, http.StatusOK)
}

type lfsBatchRequest struct {
	Operation string `json:"operation"`
	Objects   []struct {
		Oid  string `json:"oid"`
		Size int64  `json:"size"`
	} `json:"objects"`
}

// LFSBatch implements the git-lfs batch API used for large uploads.
func (t *typedHandler) LFSBatch(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	if t.h.requireRepo(w, r, t.t, vars["namespace"], vars["repo"], security.ScopeWrite) == nil {
		return
	}
	var req lfsBatchRequest
	if err := api.DecodeJSON(r, &req); err != nil {
		api.SendError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	base := t.h.baseURL(r)
	objects := make([]map[string]interface{}, 0, len(req.Objects))
	for _, o := range req.Objects {
		obj := map[string]interface{}{"oid": o.Oid, "size": o.Size, "authenticated": true}
		exists, err := t.h.repos.Blobs().Exists(r.Context(), o.Oid)
		if err != nil {
			obj["error"] = map[string]interface{}{"code": 422, "message": "invalid oid"}
		} else if req.Operation == "download" {
			if !exists {
				obj["error"] = map[string]interface{}{"code": 404, "message": "object not found"}
			} else {
				obj["actions"] = map[string]interface{}{
					"download": map[string]interface{}{"href": base + "/v1/blobs/" + o.Oid},
				}
			}
		} else if !exists {
			// Clients PUT the object without an Authorization header, so the
			// link carries a short-lived grant bound to this oid instead.
			grant := t.h.security.SignGrant("lfs:"+o.Oid, lfsGrantTTL)
			obj["actions"] = map[string]interface{}{
				"upload": map[string]interface{}{"href": base + "/api/lfs/upload/" + o.Oid + "?grant=" + grant, "header": map[string]string{}},
				"verify": map[string]interface{}{"href": base + "/api/lfs/verify?oid=" + o.Oid + "&grant=" + grant, "header": map[string]string{}},
			}
		}
		objects = append(objects, obj)
	}
	w.Header().Set("Content-Type", "application/vnd.git-lfs+json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"transfer": "basic", "objects": objects})
}

// lfsGrantTTL bounds how long an LFS upload link stays valid.
const lfsGrantTTL = 2 * time.Hour

// lfsAuthorized accepts either a caller with write scope or a valid grant
// for the object.
func (h *Layer) lfsAuthorized(r *http.Request, oid string) bool {
	if h.security.Authorize(r.Context(), security.UserFromContext(r.Context()), security.ScopeWrite) {
		return true
	}
	grant := r.URL.Query().Get("grant")
	return grant != "" && h.security.VerifyGrant("lfs:"+oid, grant) == nil
}

// LFSUpload receives raw object bytes for a batch upload action.
func (h *Layer) LFSUpload(w http.ResponseWriter, r *http.Request) {
	expected := mux.Vars(r)["oid"]
	if !h.lfsAuthorized(r, expected) {
		api.SendError(w, "authentication required", http.StatusUnauthorized)
		return
	}
	oid, size, err := h.repos.Blobs().StoreReader(r.Context(), r.Body)
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	if oid != expected {
		api.SendError(w, "uploaded content does not match oid", http.StatusBadRequest)
		return
	}
	if h.metrics != nil {
		h.metrics.AddUploadBytes(size)
	}
	api.SendJSON(w, map[string]interface{}{"oid": oid, "size": size}, http.StatusOK)
}

// LFSVerify confirms an object was stored.
func (h *Layer) LFSVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Oid  string `json:"oid"`
		Size int64  `json:"size"`
	}
	if err := api.DecodeJSON(r, &req); err != nil {
		api.SendError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if q := r.URL.Query().Get("oid"); q != "" && q != req.Oid {
		api.SendError(w, "oid mismatch", http.StatusBadRequest)
		return
	}
	if !h.lfsAuthorized(r, req.Oid) {
		api.SendError(w, "authentication required", http.StatusUnauthorized)
		return
	}
	ok, err := h.repos.Blobs().Exists(r.Context(), req.Oid)
	if err != nil || !ok {
		api.SendError(w, "object not found", http.StatusNotFound)
		return
	}
	api.SendJSON(w, map[string]interface{}{"oid": req.Oid, "size": req.Size}, http.StatusOK)
}

// Commit applies the NDJSON commit payload produced by huggingface_hub.
// Lines are {"key": "header"|"file"|"lfsFile"|"deletedFile"|"deletedFolder", "value": {...}}.
func (t *typedHandler) Commit(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	ns, name := vars["namespace"], vars["repo"]
	m := t.h.requireRepo(w, r, t.t, ns, name, security.ScopeWrite)
	if m == nil {
		return
	}
	var err error
	if err = t.h.repos.ResolveRevision(m, vars["rev"]); err != nil {
		api.SendRepoError(w, err)
		return
	}

	var (
		ops     []repo.Op
		summary string
		puts    int
		deletes int
	)
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<30))
	for {
		var line struct {
			Key   string          `json:"key"`
			Value json.RawMessage `json:"value"`
		}
		if err := dec.Decode(&line); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			api.SendError(w, "malformed commit payload: "+err.Error(), http.StatusBadRequest)
			return
		}
		switch line.Key {
		case "header":
			var hdr struct {
				Summary string `json:"summary"`
			}
			_ = json.Unmarshal(line.Value, &hdr)
			summary = hdr.Summary
		case "file":
			var f struct {
				Path     string `json:"path"`
				Content  string `json:"content"`
				Encoding string `json:"encoding"`
			}
			if err := json.Unmarshal(line.Value, &f); err != nil {
				api.SendError(w, "malformed file entry", http.StatusBadRequest)
				return
			}
			var data []byte
			if f.Encoding == "base64" || f.Encoding == "" {
				data, err = base64.StdEncoding.DecodeString(f.Content)
				if err != nil {
					api.SendError(w, "file content is not valid base64", http.StatusBadRequest)
					return
				}
			} else {
				data = []byte(f.Content)
			}
			oid, err := t.h.repos.Blobs().Store(r.Context(), data)
			if err != nil {
				api.SendRepoError(w, err)
				return
			}
			if t.h.metrics != nil {
				t.h.metrics.AddUploadBytes(int64(len(data)))
			}
			ops = append(ops, repo.Op{Kind: repo.OpPut, Path: f.Path, Oid: oid})
			puts++
		case "lfsFile":
			var f struct {
				Path string `json:"path"`
				Oid  string `json:"oid"`
				Algo string `json:"algo"`
			}
			if err := json.Unmarshal(line.Value, &f); err != nil {
				api.SendError(w, "malformed lfsFile entry", http.StatusBadRequest)
				return
			}
			if f.Algo != "" && f.Algo != "sha256" {
				api.SendError(w, "unsupported LFS hash algorithm "+f.Algo, http.StatusBadRequest)
				return
			}
			ok, err := t.h.repos.Blobs().Exists(r.Context(), f.Oid)
			if err != nil || !ok {
				api.SendError(w, "LFS object "+f.Oid+" has not been uploaded", http.StatusBadRequest)
				return
			}
			ops = append(ops, repo.Op{Kind: repo.OpPut, Path: f.Path, Oid: f.Oid})
			puts++
		case "deletedFile":
			var f struct {
				Path string `json:"path"`
			}
			_ = json.Unmarshal(line.Value, &f)
			ops = append(ops, repo.Op{Kind: repo.OpDeleteFile, Path: f.Path})
			deletes++
		case "deletedFolder":
			var f struct {
				Path string `json:"path"`
			}
			_ = json.Unmarshal(line.Value, &f)
			ops = append(ops, repo.Op{Kind: repo.OpDeleteFolder, Path: f.Path})
			deletes++
		case "copyFile":
			api.SendError(w, "copyFile operations are not supported", http.StatusBadRequest)
			return
		default:
			api.SendError(w, "unknown commit entry "+line.Key, http.StatusBadRequest)
			return
		}
	}

	m, _, err = t.h.repos.Apply(r.Context(), t.t, ns, name, ops)
	if err != nil {
		t.h.logEvent(r, "commit", string(t.t)+"/"+ns+"/"+name, false, err.Error())
		api.SendRepoError(w, err)
		return
	}
	t.h.recordOp("commit", t.t)
	t.h.logEvent(r, "commit", string(t.t)+"/"+m.ID, true, fmt.Sprintf("%d added, %d deleted: %s", puts, deletes, strings.TrimSpace(summary)))

	prefix := ""
	if t.t != repo.Model {
		prefix = "/" + t.t.Plural()
	}
	api.SendJSON(w, map[string]interface{}{
		"success":           true,
		"commitUrl":         fmt.Sprintf("%s%s/%s/commit/%s", t.h.baseURL(r), prefix, m.ID, m.Sha),
		"commitOid":         m.Sha,
		"commitMessage":     summary,
		"commitDescription": "",
		"hookOutput":        "",
	}, http.StatusOK)
}
