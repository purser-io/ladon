// Package oidcapi serves single sign-on: the public login/callback flow
// and the admin-only configuration endpoints.
package oidcapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/mux"
	"ladon/internal/api"
	"ladon/internal/audit"
	"ladon/internal/security"
	"ladon/internal/security/oidc"
)

const (
	cookieName   = "hf_oidc_flow"
	flowTTL      = 10 * time.Minute
	callbackPath = "/api/auth/oidc/callback"
)

// Handlers implements the OIDC endpoints.
type Handlers struct {
	store     *oidc.Store
	security  *security.Manager
	audit     audit.Logger
	publicURL string

	mu       sync.Mutex
	provider *oidc.Provider
	provCfg  string
}

// New creates the handlers. publicURL is the server's external base URL
// (may be empty, in which case the request's host is used).
func New(store *oidc.Store, sec *security.Manager, aud audit.Logger, publicURL string) *Handlers {
	return &Handlers{store: store, security: sec, audit: aud, publicURL: strings.TrimRight(publicURL, "/")}
}

// RegisterPublicRoutes mounts the login flow under /api/auth/oidc.
func (h *Handlers) RegisterPublicRoutes(r *mux.Router) {
	r.HandleFunc("/api/auth/oidc", h.Status).Methods(http.MethodGet)
	r.HandleFunc("/api/auth/oidc/login", h.Login).Methods(http.MethodGet)
	r.HandleFunc(callbackPath, h.Callback).Methods(http.MethodGet)
}

// RegisterAdminRoutes mounts configuration endpoints (admin only).
func (h *Handlers) RegisterAdminRoutes(r *mux.Router) {
	a := h.security.RequireAdmin
	r.HandleFunc("/oidc", a(h.GetConfig)).Methods(http.MethodGet)
	r.HandleFunc("/oidc", a(h.PutConfig)).Methods(http.MethodPut)
	r.HandleFunc("/oidc/test", a(h.Test)).Methods(http.MethodPost)
}

// PasswordLoginAllowed implements the login guard: when SSO disables
// password logins, only administrators keep break-glass access.
func (h *Handlers) PasswordLoginAllowed(u *security.User) error {
	cfg := h.store.Get()
	if cfg.Enabled && !cfg.AllowPasswordLogin && !u.IsAdmin {
		return errors.New("password login is disabled; use single sign-on")
	}
	return nil
}

func (h *Handlers) providerFor(cfg oidc.Config) *oidc.Provider {
	key := cfg.IssuerURL + "|" + cfg.ClientID + "|" + cfg.ClientSecret + "|" + cfg.Scopes + "|" + fmt.Sprint(cfg.InsecureSkipVerify)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.provider == nil || h.provCfg != key {
		h.provider = oidc.NewProvider(cfg)
		h.provCfg = key
	}
	return h.provider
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

// requestOrigin reconstructs scheme://host for the incoming request,
// honouring reverse-proxy headers.
func requestOrigin(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if v := r.Header.Get("X-Forwarded-Proto"); v != "" {
		scheme = strings.ToLower(strings.TrimSpace(strings.Split(v, ",")[0]))
	}
	host := r.Host
	if v := r.Header.Get("X-Forwarded-Host"); v != "" {
		host = strings.TrimSpace(strings.Split(v, ",")[0])
	}
	return scheme + "://" + host
}

// serverBase is the externally reachable base URL of this API.
func (h *Handlers) serverBase(r *http.Request) string {
	if h.publicURL != "" {
		return h.publicURL
	}
	return requestOrigin(r)
}

// RedirectURI is the callback the IdP must allow.
func (h *Handlers) RedirectURI(r *http.Request) string { return h.serverBase(r) + callbackPath }

func origin(u *url.URL) string { return strings.ToLower(u.Scheme + "://" + u.Host) }

// allowedReturn validates where the browser may be sent after login.
// Absolute URLs must share an origin with the UI URL, the public URL,
// the request itself, or an Origin/Referer header the browser sent.
func (h *Handlers) allowedReturn(r *http.Request, cfg oidc.Config, target string) (string, bool) {
	if target == "" {
		if cfg.UIURL != "" {
			return cfg.UIURL + "/", true
		}
		if ref := r.Header.Get("Referer"); ref != "" {
			if u, err := url.Parse(ref); err == nil && u.Host != "" {
				return origin(u) + "/", true
			}
		}
		return h.serverBase(r) + "/", true
	}
	u, err := url.Parse(target)
	if err != nil {
		return "", false
	}
	if !u.IsAbs() {
		if !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") {
			return "", false
		}
		base := cfg.UIURL
		if base == "" {
			base = h.serverBase(r)
		}
		return base + target, true
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", false
	}
	allowed := map[string]bool{strings.ToLower(requestOrigin(r)): true}
	if cfg.UIURL != "" {
		if pu, err := url.Parse(cfg.UIURL); err == nil {
			allowed[origin(pu)] = true
		}
	}
	if h.publicURL != "" {
		if pu, err := url.Parse(h.publicURL); err == nil {
			allowed[origin(pu)] = true
		}
	}
	for _, hdr := range []string{"Origin", "Referer"} {
		if v := r.Header.Get(hdr); v != "" {
			if pu, err := url.Parse(v); err == nil && pu.Host != "" {
				allowed[origin(pu)] = true
			}
		}
	}
	if !allowed[origin(u)] {
		return "", false
	}
	return target, true
}

type flowState struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	ReturnTo string `json:"r"`
}

func (h *Handlers) setFlowCookie(w http.ResponseWriter, r *http.Request, fs flowState) {
	raw, _ := json.Marshal(fs)
	payload := base64.RawURLEncoding.EncodeToString(raw)
	value := payload + "." + h.security.SignGrant("oidc:"+payload, flowTTL)
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: value, Path: "/api/auth/oidc", HttpOnly: true,
		Secure: strings.HasPrefix(h.serverBase(r), "https://"), SameSite: http.SameSiteLaxMode, MaxAge: int(flowTTL / time.Second),
	})
}

func (h *Handlers) readFlowCookie(r *http.Request) (*flowState, error) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return nil, errors.New("login session cookie missing or expired; start again")
	}
	parts := strings.SplitN(c.Value, ".", 2)
	if len(parts) != 2 {
		return nil, errors.New("bad login session cookie")
	}
	if err := h.security.VerifyGrant("oidc:"+parts[0], parts[1]); err != nil {
		return nil, errors.New("login session expired; start again")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("bad login session cookie")
	}
	var fs flowState
	if err := json.Unmarshal(raw, &fs); err != nil {
		return nil, errors.New("bad login session cookie")
	}
	return &fs, nil
}

func clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/api/auth/oidc", HttpOnly: true, MaxAge: -1})
}

// Status serves GET /api/auth/oidc: what the login page needs to know.
func (h *Handlers) Status(w http.ResponseWriter, r *http.Request) {
	cfg := h.store.Get()
	api.SendJSON(w, map[string]interface{}{
		"enabled":            cfg.Enabled,
		"provider":           cfg.Provider,
		"displayName":        cfg.Label(),
		"allowPasswordLogin": !cfg.Enabled || cfg.AllowPasswordLogin,
		"loginUrl":           "/api/auth/oidc/login",
	}, http.StatusOK)
}

// Login serves GET /api/auth/oidc/login?return_to=...: starts the flow.
func (h *Handlers) Login(w http.ResponseWriter, r *http.Request) {
	cfg := h.store.Get()
	if !cfg.Enabled {
		api.SendError(w, "single sign-on is not enabled", http.StatusNotFound)
		return
	}
	returnTo, ok := h.allowedReturn(r, cfg, r.URL.Query().Get("return_to"))
	if !ok {
		api.SendError(w, "return_to is not an allowed origin", http.StatusBadRequest)
		return
	}
	pk := oidc.NewPKCE()
	fs := flowState{State: oidc.RandomString(24), Nonce: oidc.RandomString(24), Verifier: pk.Verifier, ReturnTo: returnTo}
	authURL, err := h.providerFor(cfg).AuthURL(r.Context(), h.RedirectURI(r), fs.State, fs.Nonce, pk)
	if err != nil {
		log.Printf("oidc: %v", err)
		h.logEvent(r, "sso.login", "", false, err.Error())
		h.redirectError(w, r, returnTo, "The identity provider is not reachable: "+err.Error())
		return
	}
	h.setFlowCookie(w, r, fs)
	http.Redirect(w, r, authURL, http.StatusFound)
}

// redirectError sends the browser back to the UI with an error message.
func (h *Handlers) redirectError(w http.ResponseWriter, r *http.Request, returnTo, msg string) {
	u, err := url.Parse(returnTo)
	if err != nil {
		api.SendError(w, msg, http.StatusBadGateway)
		return
	}
	u.Fragment = ""
	q := u.Query()
	q.Set("sso_error", msg)
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

// Callback serves GET /api/auth/oidc/callback: finishes the flow.
func (h *Handlers) Callback(w http.ResponseWriter, r *http.Request) {
	cfg := h.store.Get()
	clearCookie(w)
	fs, err := h.readFlowCookie(r)
	if err != nil {
		api.SendError(w, err.Error(), http.StatusBadRequest)
		return
	}
	q := r.URL.Query()
	if q.Get("state") == "" || q.Get("state") != fs.State {
		api.SendError(w, "state mismatch", http.StatusBadRequest)
		return
	}
	if e := q.Get("error"); e != "" {
		msg := e
		if d := q.Get("error_description"); d != "" {
			msg += ": " + d
		}
		h.logEvent(r, "sso.login", "", false, msg)
		h.redirectError(w, r, fs.ReturnTo, msg)
		return
	}
	if !cfg.Enabled {
		h.redirectError(w, r, fs.ReturnTo, "single sign-on was disabled")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	prov := h.providerFor(cfg)
	tokens, err := prov.Exchange(ctx, q.Get("code"), h.RedirectURI(r), fs.Verifier)
	if err != nil {
		log.Printf("oidc: %v", err)
		h.logEvent(r, "sso.login", "", false, err.Error())
		h.redirectError(w, r, fs.ReturnTo, err.Error())
		return
	}
	claims, err := prov.VerifyIDToken(ctx, tokens.IDToken, fs.Nonce)
	if err != nil {
		log.Printf("oidc: %v", err)
		h.logEvent(r, "sso.login", "", false, err.Error())
		h.redirectError(w, r, fs.ReturnTo, err.Error())
		return
	}
	var userinfo oidc.Claims
	if claims.Get(cfg.GroupsClaim) == nil || claims.String(cfg.UsernameClaim) == "" {
		if ui, err := prov.Userinfo(ctx, tokens.AccessToken); err == nil {
			userinfo = ui
		} else {
			log.Printf("oidc: %v", err)
		}
	}
	ident := cfg.IdentityFrom(claims, userinfo)
	ext := security.ExternalUser{
		Username:   ident.Username,
		Email:      ident.Email,
		Groups:     append(append([]string{}, ident.Groups...), cfg.DefaultGroups...),
		SyncGroups: cfg.SyncGroups,
		AutoCreate: cfg.AutoCreateUsers,
	}
	if len(cfg.AdminGroups) > 0 {
		isAdmin := false
		for _, g := range ident.Groups {
			for _, a := range cfg.AdminGroups {
				if strings.EqualFold(g, a) {
					isAdmin = true
				}
			}
		}
		ext.IsAdmin = &isAdmin
	}
	token, user, err := h.security.LoginExternal(ctx, ext)
	if err != nil {
		h.logEvent(r, "sso.login", ident.Username, false, err.Error())
		msg := "sign-in failed: " + err.Error()
		if errors.Is(err, security.ErrSSOUserUnknown) {
			msg = fmt.Sprintf("no local account for %q and automatic account creation is off", ident.Username)
		}
		h.redirectError(w, r, fs.ReturnTo, msg)
		return
	}
	h.logEvent(r.WithContext(security.WithUser(r.Context(), user)), "sso.login", user.Username, true, cfg.Provider)
	u, err := url.Parse(fs.ReturnTo)
	if err != nil {
		api.SendError(w, "bad return URL", http.StatusBadRequest)
		return
	}
	frag := url.Values{"sso_token": {token}, "expires_in": {fmt.Sprintf("%d", int64(h.security.Config().JWTExpiry/time.Second))}}
	u.Fragment = frag.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

// GetConfig serves GET /oidc (admin).
func (h *Handlers) GetConfig(w http.ResponseWriter, r *http.Request) {
	cfg := h.store.Get()
	out := cfg.Public()
	out["redirectUri"] = h.RedirectURI(r)
	api.SendJSON(w, out, http.StatusOK)
}

// PutConfig serves PUT /oidc (admin). Fields absent from the body keep
// their current value; an empty clientSecret keeps the stored secret.
func (h *Handlers) PutConfig(w http.ResponseWriter, r *http.Request) {
	cfg := h.store.Get()
	cfg.ClientSecret = ""
	if err := api.DecodeJSON(r, &cfg); err != nil {
		api.SendError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	saved, err := h.store.Put(cfg)
	if err != nil {
		if errors.Is(err, oidc.ErrInvalid) {
			api.SendError(w, err.Error(), http.StatusBadRequest)
			return
		}
		api.SendError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	h.logEvent(r, "oidc.update", saved.Provider, true, fmt.Sprintf("enabled=%t issuer=%s", saved.Enabled, saved.IssuerURL))
	out := saved.Public()
	out["redirectUri"] = h.RedirectURI(r)
	api.SendJSON(w, out, http.StatusOK)
}

// Test serves POST /oidc/test (admin): runs discovery and fetches the
// JWKS for the posted (or saved) configuration without saving it.
func (h *Handlers) Test(w http.ResponseWriter, r *http.Request) {
	cfg := h.store.Get()
	if r.ContentLength != 0 {
		in := cfg
		in.ClientSecret = ""
		if err := api.DecodeJSON(r, &in); err != nil {
			api.SendError(w, "invalid request body", http.StatusBadRequest)
			return
		}
		if in.ClientSecret == "" {
			in.ClientSecret = cfg.ClientSecret
		}
		in.Enabled = true
		if err := in.Normalise(); err != nil {
			api.SendError(w, err.Error(), http.StatusBadRequest)
			return
		}
		cfg = in
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	prov := oidc.NewProvider(cfg)
	d, err := prov.Discover(ctx)
	if err != nil {
		api.SendJSON(w, map[string]interface{}{"ok": false, "error": err.Error(), "discoveryUrl": oidc.DiscoveryURL(cfg.IssuerURL)}, http.StatusOK)
		return
	}
	warnings := []string{}
	if len(d.CodeChallengeMethods) > 0 {
		s256 := false
		for _, m := range d.CodeChallengeMethods {
			if m == "S256" {
				s256 = true
			}
		}
		if !s256 {
			warnings = append(warnings, "provider does not advertise PKCE S256")
		}
	}
	if len(d.ClaimsSupported) > 0 {
		found := false
		for _, c := range d.ClaimsSupported {
			if c == strings.Split(cfg.GroupsClaim, ".")[0] {
				found = true
			}
		}
		if !found {
			warnings = append(warnings, fmt.Sprintf("provider does not advertise the %q claim; group mapping may need a mapper on the IdP side", cfg.GroupsClaim))
		}
	}
	api.SendJSON(w, map[string]interface{}{
		"ok": true, "issuer": d.Issuer, "authorizationEndpoint": d.AuthorizationEndpoint, "tokenEndpoint": d.TokenEndpoint,
		"userinfoEndpoint": d.UserinfoEndpoint, "jwksUri": d.JWKSURI, "scopesSupported": d.ScopesSupported,
		"redirectUri": h.RedirectURI(r), "warnings": warnings,
	}, http.StatusOK)
}
