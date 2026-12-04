// Package transferapi exposes export/import for air-gapped transfers.
// Every route is admin only.
package transferapi

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gorilla/mux"
	"ladon/internal/api"
	"ladon/internal/audit"
	"ladon/internal/security"
	"ladon/internal/transfer"
)

// Handlers serves the transfer API.
type Handlers struct {
	mgr      *transfer.Manager
	security *security.Manager
	audit    audit.Logger
}

// New creates the handlers.
func New(mgr *transfer.Manager, sec *security.Manager, aud audit.Logger) *Handlers {
	return &Handlers{mgr: mgr, security: sec, audit: aud}
}

// RegisterRoutes mounts the routes under r (admin only).
func (h *Handlers) RegisterRoutes(r *mux.Router) {
	a := h.security.RequireAdmin
	r.HandleFunc("/transfer", a(h.Overview)).Methods(http.MethodGet)
	r.HandleFunc("/transfer/destinations", a(h.ListDestinations)).Methods(http.MethodGet)
	r.HandleFunc("/transfer/destinations", a(h.CreateDestination)).Methods(http.MethodPost)
	r.HandleFunc("/transfer/destinations/{name}", a(h.UpdateDestination)).Methods(http.MethodPut)
	r.HandleFunc("/transfer/destinations/{name}", a(h.DeleteDestination)).Methods(http.MethodDelete)
	r.HandleFunc("/transfer/destinations/{name}/test", a(h.TestDestination)).Methods(http.MethodPost)
	r.HandleFunc("/transfer/exports", a(h.ListExports)).Methods(http.MethodGet)
	r.HandleFunc("/transfer/exports", a(h.StartExport)).Methods(http.MethodPost)
	r.HandleFunc("/transfer/exports/reset", a(h.ResetDelta)).Methods(http.MethodPost)
	r.HandleFunc("/transfer/sources", a(h.ListSources)).Methods(http.MethodGet)
	r.HandleFunc("/transfer/profiles", a(h.ListProfiles)).Methods(http.MethodGet)
	r.HandleFunc("/transfer/profiles", a(h.CreateProfile)).Methods(http.MethodPost)
	r.HandleFunc("/transfer/profiles/{name}", a(h.UpdateProfile)).Methods(http.MethodPut)
	r.HandleFunc("/transfer/profiles/{name}", a(h.DeleteProfile)).Methods(http.MethodDelete)
	r.HandleFunc("/transfer/profiles/{name}/export", a(h.ExportProfile)).Methods(http.MethodPost)
	r.HandleFunc("/transfer/profiles/{name}/reset", a(h.ResetProfile)).Methods(http.MethodPost)
	r.HandleFunc("/transfer/bundles", a(h.ListBundles)).Methods(http.MethodGet)
	r.HandleFunc("/transfer/imports", a(h.ListImports)).Methods(http.MethodGet)
	r.HandleFunc("/transfer/imports", a(h.StartImport)).Methods(http.MethodPost)
	r.HandleFunc("/transfer/jobs", a(h.ListJobs)).Methods(http.MethodGet)
	r.HandleFunc("/transfer/jobs/{id}", a(h.GetJob)).Methods(http.MethodGet)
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

func sendErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, transfer.ErrDestNotFound), errors.Is(err, transfer.ErrNotFound), errors.Is(err, transfer.ErrProfileNotFound):
		api.SendError(w, err.Error(), http.StatusNotFound)
	case errors.Is(err, transfer.ErrDestExists), errors.Is(err, transfer.ErrProfileExists):
		api.SendError(w, err.Error(), http.StatusConflict)
	case errors.Is(err, transfer.ErrInvalid):
		api.SendError(w, err.Error(), http.StatusBadRequest)
	case errors.Is(err, transfer.ErrJobRunning):
		api.SendError(w, err.Error(), http.StatusConflict)
	default:
		api.SendError(w, err.Error(), http.StatusInternalServerError)
	}
}

// Overview serves GET /transfer.
func (h *Handlers) Overview(w http.ResponseWriter, r *http.Request) {
	st := h.mgr.Store()
	jobs := st.Jobs()
	var last interface{}
	if len(jobs) > 0 {
		last = jobs[0]
	}
	api.SendJSON(w, map[string]interface{}{
		"instanceId":         st.InstanceID(),
		"defaultSplitBytes":  h.mgr.DefaultSplit(),
		"defaultDestination": h.mgr.DefaultDestination().Public(),
		"exports":            len(st.Exports()),
		"imports":            len(st.Imports()),
		"lastJob":            last,
	}, http.StatusOK)
}

func (h *Handlers) destinations() []map[string]interface{} {
	out := []map[string]interface{}{}
	hasLocal := false
	for _, d := range h.mgr.Store().Destinations() {
		if d.Name == "local" {
			hasLocal = true
		}
		out = append(out, d.Public())
	}
	if !hasLocal {
		v := h.mgr.DefaultDestination().Public()
		v["builtin"] = true
		out = append([]map[string]interface{}{v}, out...)
	}
	return out
}

// ListDestinations serves GET /transfer/destinations.
func (h *Handlers) ListDestinations(w http.ResponseWriter, r *http.Request) {
	api.SendJSON(w, map[string]interface{}{"items": h.destinations()}, http.StatusOK)
}

// CreateDestination serves POST /transfer/destinations.
func (h *Handlers) CreateDestination(w http.ResponseWriter, r *http.Request) {
	var d transfer.Destination
	if err := api.DecodeJSON(r, &d); err != nil {
		api.SendError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	saved, err := h.mgr.Store().PutDestination(d, true)
	if err != nil {
		sendErr(w, err)
		return
	}
	h.logEvent(r, "transfer.destination.create", saved.Name, true, saved.Type)
	api.SendJSON(w, saved.Public(), http.StatusCreated)
}

// UpdateDestination serves PUT /transfer/destinations/{name}.
func (h *Handlers) UpdateDestination(w http.ResponseWriter, r *http.Request) {
	var d transfer.Destination
	if err := api.DecodeJSON(r, &d); err != nil {
		api.SendError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	d.Name = mux.Vars(r)["name"]
	saved, err := h.mgr.Store().PutDestination(d, false)
	if errors.Is(err, transfer.ErrDestNotFound) && d.Name == "local" {
		saved, err = h.mgr.Store().PutDestination(d, true)
	}
	if err != nil {
		sendErr(w, err)
		return
	}
	h.logEvent(r, "transfer.destination.update", saved.Name, true, "")
	api.SendJSON(w, saved.Public(), http.StatusOK)
}

// DeleteDestination serves DELETE /transfer/destinations/{name}.
func (h *Handlers) DeleteDestination(w http.ResponseWriter, r *http.Request) {
	name := mux.Vars(r)["name"]
	if err := h.mgr.Store().DeleteDestination(name); err != nil {
		sendErr(w, err)
		return
	}
	h.logEvent(r, "transfer.destination.delete", name, true, "")
	w.WriteHeader(http.StatusNoContent)
}

// TestDestination serves POST /transfer/destinations/{name}/test by listing it.
func (h *Handlers) TestDestination(w http.ResponseWriter, r *http.Request) {
	name := mux.Vars(r)["name"]
	var d transfer.Destination
	var err error
	if name == "local" {
		d, err = h.mgr.Store().Destination(name)
		if err != nil {
			d = h.mgr.DefaultDestination()
			err = nil
		}
	} else {
		d, err = h.mgr.Store().Destination(name)
	}
	if err != nil {
		sendErr(w, err)
		return
	}
	sink, err := d.Sink()
	if err != nil {
		api.SendError(w, "cannot open destination: "+err.Error(), http.StatusBadGateway)
		return
	}
	names, err := sink.List(r.Context())
	if err != nil {
		api.SendError(w, "cannot list destination: "+err.Error(), http.StatusBadGateway)
		return
	}
	bundles := 0
	for _, n := range names {
		if strings.HasSuffix(n, ".manifest.json") {
			bundles++
		}
	}
	api.SendJSON(w, map[string]interface{}{"ok": true, "location": sink.Describe(), "files": len(names), "bundles": bundles}, http.StatusOK)
}

// ListExports serves GET /transfer/exports.
func (h *Handlers) ListExports(w http.ResponseWriter, r *http.Request) {
	api.SendJSON(w, map[string]interface{}{"items": h.mgr.Store().Exports()}, http.StatusOK)
}

type exportRequest struct {
	Destination string `json:"destination"`
	Mode        string `json:"mode"`
	SplitBytes  int64  `json:"splitBytes"`
	Label       string `json:"label"`
	// Selection picks sources by name; omitted means everything.
	Selection *transfer.Selection `json:"selection"`
	// Deprecated category switches, honoured when no selection is given.
	IncludeRepos   *bool `json:"includeRepositories"`
	IncludeRemotes *bool `json:"includeRemoteCaches"`
	IncludeApt     *bool `json:"includeApt"`
}

// selection resolves the request's selection, mapping the old category
// switches onto whole-kind selections.
func (req exportRequest) selection() *transfer.Selection {
	if req.Selection != nil {
		return req.Selection
	}
	sel := transfer.Everything()
	if req.IncludeRepos != nil && !*req.IncludeRepos {
		sel.Repositories = nil
	}
	if req.IncludeRemotes != nil && !*req.IncludeRemotes {
		sel.Remotes = nil
	}
	if req.IncludeApt != nil && !*req.IncludeApt {
		sel.AptRepos = nil
	}
	return sel
}

func validExport(w http.ResponseWriter, req exportRequest) bool {
	if req.Mode != "" && req.Mode != "full" && req.Mode != "incremental" {
		api.SendError(w, "mode must be full or incremental", http.StatusBadRequest)
		return false
	}
	if req.SplitBytes != 0 && req.SplitBytes < 1<<20 {
		api.SendError(w, "splitBytes must be at least 1 MiB", http.StatusBadRequest)
		return false
	}
	return true
}

// StartExport serves POST /transfer/exports and returns the job (202).
func (h *Handlers) StartExport(w http.ResponseWriter, r *http.Request) {
	var req exportRequest
	if r.ContentLength != 0 {
		if err := api.DecodeJSON(r, &req); err != nil {
			api.SendError(w, "invalid request body", http.StatusBadRequest)
			return
		}
	}
	if !validExport(w, req) {
		return
	}
	p := transfer.ExportParams{Destination: req.Destination, Mode: req.Mode, SplitBytes: req.SplitBytes, Label: req.Label, Selection: req.selection()}
	job, err := h.mgr.Export(p)
	if err != nil {
		sendErr(w, err)
		return
	}
	h.logEvent(r, "transfer.export", job.ID, true, req.Destination)
	api.SendJSON(w, job, http.StatusAccepted)
}

// ResetDelta serves POST /transfer/exports/reset: every chain, or the one
// named by ?chain= (e.g. "all" or "profile-ubuntu").
func (h *Handlers) ResetDelta(w http.ResponseWriter, r *http.Request) {
	chain := r.URL.Query().Get("chain")
	if strings.ContainsAny(chain, "/\\") || strings.Contains(chain, "..") {
		api.SendError(w, "invalid chain", http.StatusBadRequest)
		return
	}
	if err := h.mgr.Store().ResetDelta(chain); err != nil {
		sendErr(w, err)
		return
	}
	h.logEvent(r, "transfer.export.reset", chain, true, "next export will be full")
	api.SendJSON(w, map[string]string{"message": "delta tracking reset; the next export will be a full bundle"}, http.StatusOK)
}

// ListSources serves GET /transfer/sources.
func (h *Handlers) ListSources(w http.ResponseWriter, r *http.Request) {
	src, err := h.mgr.AvailableSources()
	if err != nil {
		sendErr(w, err)
		return
	}
	api.SendJSON(w, src, http.StatusOK)
}

// profileView adds the latest export of a profile.
func (h *Handlers) profileView(p transfer.Profile, exports []transfer.Bundle) map[string]interface{} {
	v := map[string]interface{}{
		"name": p.Name, "description": p.Description, "destination": p.Destination,
		"selection": p.Selection, "splitBytes": p.SplitBytes, "createdAt": p.CreatedAt, "updatedAt": p.UpdatedAt,
	}
	count := 0
	for _, b := range exports { // newest first
		if b.Profile != p.Name {
			continue
		}
		if count == 0 {
			v["lastExport"] = b
		}
		count++
	}
	v["exports"] = count
	return v
}

// ListProfiles serves GET /transfer/profiles.
func (h *Handlers) ListProfiles(w http.ResponseWriter, r *http.Request) {
	exports := h.mgr.Store().Exports()
	out := []map[string]interface{}{}
	for _, p := range h.mgr.Store().Profiles() {
		out = append(out, h.profileView(p, exports))
	}
	api.SendJSON(w, map[string]interface{}{"items": out}, http.StatusOK)
}

func (h *Handlers) putProfile(w http.ResponseWriter, r *http.Request, create bool) {
	var p transfer.Profile
	if err := api.DecodeJSON(r, &p); err != nil {
		api.SendError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if !create {
		p.Name = mux.Vars(r)["name"]
	}
	if _, err := h.mgr.Store().Destination(p.Destination); err != nil && p.Destination != "local" {
		api.SendError(w, "unknown destination "+p.Destination, http.StatusBadRequest)
		return
	}
	saved, err := h.mgr.Store().PutProfile(p, create)
	if err != nil {
		sendErr(w, err)
		return
	}
	action := "transfer.profile.update"
	status := http.StatusOK
	if create {
		action, status = "transfer.profile.create", http.StatusCreated
	}
	h.logEvent(r, action, saved.Name, true, "")
	api.SendJSON(w, h.profileView(saved, h.mgr.Store().Exports()), status)
}

// CreateProfile serves POST /transfer/profiles.
func (h *Handlers) CreateProfile(w http.ResponseWriter, r *http.Request) { h.putProfile(w, r, true) }

// UpdateProfile serves PUT /transfer/profiles/{name}.
func (h *Handlers) UpdateProfile(w http.ResponseWriter, r *http.Request) { h.putProfile(w, r, false) }

// DeleteProfile serves DELETE /transfer/profiles/{name}.
func (h *Handlers) DeleteProfile(w http.ResponseWriter, r *http.Request) {
	name := mux.Vars(r)["name"]
	if err := h.mgr.Store().DeleteProfile(name); err != nil {
		sendErr(w, err)
		return
	}
	h.logEvent(r, "transfer.profile.delete", name, true, "")
	w.WriteHeader(http.StatusNoContent)
}

// ExportProfile serves POST /transfer/profiles/{name}/export.
func (h *Handlers) ExportProfile(w http.ResponseWriter, r *http.Request) {
	var req exportRequest
	if r.ContentLength != 0 {
		if err := api.DecodeJSON(r, &req); err != nil {
			api.SendError(w, "invalid request body", http.StatusBadRequest)
			return
		}
	}
	if !validExport(w, req) {
		return
	}
	name := mux.Vars(r)["name"]
	job, err := h.mgr.Export(transfer.ExportParams{Profile: name, Destination: req.Destination, Mode: req.Mode, SplitBytes: req.SplitBytes, Label: req.Label})
	if err != nil {
		sendErr(w, err)
		return
	}
	h.logEvent(r, "transfer.export", job.ID, true, "profile "+name)
	api.SendJSON(w, job, http.StatusAccepted)
}

// ResetProfile serves POST /transfer/profiles/{name}/reset.
func (h *Handlers) ResetProfile(w http.ResponseWriter, r *http.Request) {
	name := mux.Vars(r)["name"]
	if _, err := h.mgr.Store().Profile(name); err != nil {
		sendErr(w, err)
		return
	}
	if err := h.mgr.Store().ResetDelta(transfer.ProfileDeltaKey(name)); err != nil {
		sendErr(w, err)
		return
	}
	h.logEvent(r, "transfer.export.reset", name, true, "next profile export will be full")
	api.SendJSON(w, map[string]string{"message": "the next export of " + name + " will be a full bundle"}, http.StatusOK)
}

func importParams(r *http.Request) transfer.ImportParams {
	q := r.URL.Query()
	return transfer.ImportParams{Destination: q.Get("destination"), Path: q.Get("path"), BundleID: q.Get("bundleId"), Force: q.Get("force") == "true"}
}

// ListBundles serves GET /transfer/bundles?destination=|path=.
func (h *Handlers) ListBundles(w http.ResponseWriter, r *http.Request) {
	items, err := h.mgr.ListBundles(r.Context(), importParams(r))
	if err != nil {
		sendErr(w, err)
		return
	}
	if items == nil {
		items = []transfer.Available{}
	}
	api.SendJSON(w, map[string]interface{}{"items": items}, http.StatusOK)
}

// ListImports serves GET /transfer/imports.
func (h *Handlers) ListImports(w http.ResponseWriter, r *http.Request) {
	api.SendJSON(w, map[string]interface{}{"items": h.mgr.Store().Imports()}, http.StatusOK)
}

// StartImport serves POST /transfer/imports and returns the job (202).
func (h *Handlers) StartImport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Destination string `json:"destination"`
		Path        string `json:"path"`
		BundleID    string `json:"bundleId"`
		Force       bool   `json:"force"`
	}
	if r.ContentLength != 0 {
		if err := api.DecodeJSON(r, &req); err != nil {
			api.SendError(w, "invalid request body", http.StatusBadRequest)
			return
		}
	}
	job, err := h.mgr.Import(transfer.ImportParams{Destination: req.Destination, Path: req.Path, BundleID: req.BundleID, Force: req.Force})
	if err != nil {
		sendErr(w, err)
		return
	}
	h.logEvent(r, "transfer.import", job.ID, true, req.BundleID)
	api.SendJSON(w, job, http.StatusAccepted)
}

// ListJobs serves GET /transfer/jobs.
func (h *Handlers) ListJobs(w http.ResponseWriter, r *http.Request) {
	api.SendJSON(w, map[string]interface{}{"items": h.mgr.Store().Jobs()}, http.StatusOK)
}

// GetJob serves GET /transfer/jobs/{id}.
func (h *Handlers) GetJob(w http.ResponseWriter, r *http.Request) {
	job, ok := h.mgr.Store().Job(mux.Vars(r)["id"])
	if !ok {
		api.SendError(w, "job not found", http.StatusNotFound)
		return
	}
	// Long-poll briefly so UIs can wait without hammering.
	if r.URL.Query().Get("wait") == "true" && job.Status == "running" {
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			time.Sleep(500 * time.Millisecond)
			if j, ok := h.mgr.Store().Job(job.ID); ok {
				job = j
				if job.Status != "running" {
					break
				}
			}
		}
	}
	api.SendJSON(w, job, http.StatusOK)
}
