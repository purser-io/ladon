// Package vulnapi exposes the vulnerability gate: policy, scanner status,
// findings and enforcement activity. Every route is admin only.
package vulnapi

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/gorilla/mux"
	"ladon/internal/api"
	"ladon/internal/audit"
	"ladon/internal/security"
	"ladon/internal/vuln"
	"ladon/internal/vulngate"
)

// Handlers serves the vulnerability gate API.
type Handlers struct {
	gate     *vulngate.Gate
	security *security.Manager
	audit    audit.Logger
}

// New creates the handlers and routes enforcement events to the audit log.
func New(gate *vulngate.Gate, sec *security.Manager, aud audit.Logger) *Handlers {
	h := &Handlers{gate: gate, security: sec, audit: aud}
	if aud != nil {
		gate.OnEvent(func(ev vulngate.Event) {
			e := audit.Event{Timestamp: ev.Time, Action: "vuln." + ev.Action, Resource: ev.Remote + "/" + ev.Package, Success: true, Username: "vulnerability-gate"}
			e.Details = ev.Version + " " + ev.Reason
			_ = aud.Log(context.Background(), e)
		})
	}
	return h
}

// RegisterRoutes mounts the routes under r.
func (h *Handlers) RegisterRoutes(r *mux.Router) {
	a := h.security.RequireAdmin
	r.HandleFunc("/vulnerabilities", a(h.Overview)).Methods(http.MethodGet)
	r.HandleFunc("/vulnerabilities/policy", a(h.GetPolicy)).Methods(http.MethodGet)
	r.HandleFunc("/vulnerabilities/policy", a(h.PutPolicy)).Methods(http.MethodPut)
	r.HandleFunc("/vulnerabilities/databases/update", a(h.UpdateDatabases)).Methods(http.MethodPost)
	r.HandleFunc("/vulnerabilities/rescan", a(h.Rescan)).Methods(http.MethodPost)
	r.HandleFunc("/vulnerabilities/remotes/{name}/blocked", a(h.Blocked)).Methods(http.MethodGet)
	r.HandleFunc("/vulnerabilities/events", a(h.Events)).Methods(http.MethodGet)
}

func (h *Handlers) logEvent(r *http.Request, action, details string) {
	if h.audit == nil {
		return
	}
	e := audit.FromRequest(r, action, "vulnerability-gate", true)
	e.Details = details
	if u := security.UserFromContext(r.Context()); u != nil {
		e.UserID, e.Username = u.ID, u.Username
	}
	_ = h.audit.Log(r.Context(), e)
}

// Overview serves GET /vulnerabilities.
func (h *Handlers) Overview(w http.ResponseWriter, r *http.Request) {
	api.SendJSON(w, map[string]interface{}{
		"policy":   h.gate.Engine().Policy(),
		"scanners": h.gate.Engine().Status(r.Context()),
		"run":      h.gate.Run(),
		"remotes":  h.gate.Summary(r.Context()),
	}, http.StatusOK)
}

// GetPolicy serves GET /vulnerabilities/policy.
func (h *Handlers) GetPolicy(w http.ResponseWriter, r *http.Request) {
	api.SendJSON(w, h.gate.Engine().Policy(), http.StatusOK)
}

// PutPolicy serves PUT /vulnerabilities/policy.
func (h *Handlers) PutPolicy(w http.ResponseWriter, r *http.Request) {
	p := vuln.DefaultPolicy()
	if err := api.DecodeJSON(r, &p); err != nil {
		api.SendError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	by := ""
	if u := security.UserFromContext(r.Context()); u != nil {
		by = u.Username
	}
	saved, err := h.gate.Engine().Policies().Put(p, by)
	if err != nil {
		api.SendError(w, err.Error(), http.StatusBadRequest)
		return
	}
	h.logEvent(r, "vuln.policy.update", "enabled="+strconv.FormatBool(saved.Enabled)+" mode="+saved.Mode)
	// Apply it to what is already held.
	h.gate.Kick()
	api.SendJSON(w, saved, http.StatusOK)
}

// UpdateDatabases serves POST /vulnerabilities/databases/update. The
// download runs in the background; poll the overview for the result.
func (h *Handlers) UpdateDatabases(w http.ResponseWriter, r *http.Request) {
	if h.gate.Engine().Status(r.Context()).Updating {
		api.SendError(w, "a database update is already running", http.StatusConflict)
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
		defer cancel()
		if _, err := h.gate.Engine().UpdateDBs(ctx); err == nil {
			h.gate.Kick()
		}
	}()
	h.logEvent(r, "vuln.databases.update", "")
	api.SendJSON(w, map[string]string{"message": "database update started"}, http.StatusAccepted)
}

// Rescan serves POST /vulnerabilities/rescan.
func (h *Handlers) Rescan(w http.ResponseWriter, r *http.Request) {
	if !h.gate.Engine().Policy().Enabled {
		api.SendError(w, "the vulnerability gate is off", http.StatusConflict)
		return
	}
	if h.gate.Run().Running {
		api.SendError(w, vulngate.ErrRunning.Error(), http.StatusConflict)
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Hour)
		defer cancel()
		if err := h.gate.RescanAll(ctx, "manual"); err != nil && !errors.Is(err, vulngate.ErrRunning) {
			_ = err // reported through the run status
		}
	}()
	h.logEvent(r, "vuln.rescan", "")
	api.SendJSON(w, map[string]string{"message": "re-check started"}, http.StatusAccepted)
}

// Blocked serves GET /vulnerabilities/remotes/{name}/blocked.
func (h *Handlers) Blocked(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 2000 {
		limit = 200
	}
	list, total := h.gate.Blocked(r.Context(), mux.Vars(r)["name"], r.URL.Query().Get("q"), limit)
	if list == nil {
		list = []vulngate.BlockedPackage{}
	}
	api.SendJSON(w, map[string]interface{}{"items": list, "total": total}, http.StatusOK)
}

// Events serves GET /vulnerabilities/events.
func (h *Handlers) Events(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	api.SendJSON(w, map[string]interface{}{"items": h.gate.Events(limit)}, http.StatusOK)
}
