package huggingface

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gorilla/mux"
	"ladon/internal/api"
	"ladon/internal/security"
)

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// Login exchanges credentials for a session token.
func (h *Layer) Login(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := api.DecodeJSON(r, &req); err != nil {
		api.SendError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	token, user, err := h.security.Login(r.Context(), req.Username, req.Password)
	if err != nil {
		h.logEvent(r, "login", req.Username, false, err.Error())
		if errors.Is(err, security.ErrUserDisabled) {
			api.SendError(w, "user is disabled", http.StatusForbidden)
			return
		}
		api.SendError(w, "invalid credentials", http.StatusUnauthorized)
		return
	}
	if h.loginGuard != nil {
		if err := h.loginGuard(user); err != nil {
			h.logEvent(r, "login", req.Username, false, err.Error())
			api.SendError(w, err.Error(), http.StatusForbidden)
			return
		}
	}
	ctx := security.WithUser(r.Context(), user)
	h.logEvent(r.WithContext(ctx), "login", user.Username, true, "")
	scopes := h.security.EffectiveScopes(r.Context(), user)
	api.SendJSON(w, map[string]interface{}{
		"token":      token,
		"username":   user.Username,
		"expires_in": int64(h.security.Config().JWTExpiry / time.Second),
		"scopes":     scopes,
		"is_admin":   user.IsAdmin,
		"user":       h.userView(r, user),
	}, http.StatusOK)
}

// Logout is stateless; sessions expire on their own.
func (h *Layer) Logout(w http.ResponseWriter, r *http.Request) {
	h.logEvent(r, "logout", "", true, "")
	api.SendJSON(w, map[string]string{"message": "logged out"}, http.StatusOK)
}

func (h *Layer) userView(r *http.Request, u *security.User) map[string]interface{} {
	scopes := h.security.EffectiveScopes(r.Context(), u)
	return map[string]interface{}{
		"id":          u.ID,
		"username":    u.Username,
		"email":       u.Email,
		"is_admin":    u.IsAdmin,
		"disabled":    u.Disabled,
		"scopes":      scopes,
		"permissions": scopes,
		"groups":      u.Groups,
		"created_at":  u.CreatedAt,
		"auth_source": authSource(u),
	}
}

// WhoAmI mirrors the Hub's /api/whoami-v2 response.
func (h *Layer) WhoAmI(w http.ResponseWriter, r *http.Request) {
	u := security.UserFromContext(r.Context())
	scopes := h.security.EffectiveScopes(r.Context(), u)
	role := "read"
	for _, s := range scopes {
		if s == security.ScopeWrite {
			role = "write"
		}
	}
	view := h.userView(r, u)
	view["type"] = "user"
	view["name"] = u.Username
	view["fullname"] = u.Username
	view["orgs"] = []interface{}{}
	view["auth"] = map[string]interface{}{
		"type": "access_token",
		"accessToken": map[string]interface{}{
			"displayName": "session",
			"role":        role,
		},
	}
	api.SendJSON(w, view, http.StatusOK)
}

type tokenView struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Scopes     []string  `json:"scopes"`
	CreatedAt  time.Time `json:"createdAt"`
	LastUsedAt time.Time `json:"lastUsedAt,omitempty"`
}

func toTokenView(t *security.APIToken) tokenView {
	return tokenView{ID: t.ID, Name: t.Name, Scopes: t.Scopes, CreatedAt: t.CreatedAt, LastUsedAt: t.LastUsedAt}
}

// ListTokens returns the caller's API tokens (without secrets).
func (h *Layer) ListTokens(w http.ResponseWriter, r *http.Request) {
	u := security.UserFromContext(r.Context())
	tokens, err := h.security.ListAPITokens(r.Context(), u)
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	out := make([]tokenView, 0, len(tokens))
	for _, t := range tokens {
		out = append(out, toTokenView(t))
	}
	api.SendJSON(w, out, http.StatusOK)
}

// CreateToken mints an API token and returns the secret once.
func (h *Layer) CreateToken(w http.ResponseWriter, r *http.Request) {
	u := security.UserFromContext(r.Context())
	var req struct {
		Name   string   `json:"name"`
		Scopes []string `json:"scopes"`
	}
	if r.ContentLength != 0 {
		if err := api.DecodeJSON(r, &req); err != nil {
			api.SendError(w, "invalid request body", http.StatusBadRequest)
			return
		}
	}
	secret, t, err := h.security.CreateAPIToken(r.Context(), u, req.Name, req.Scopes)
	if err != nil {
		api.SendRepoError(w, err)
		return
	}
	h.logEvent(r, "token.create", t.Name, true, "")
	api.SendJSON(w, map[string]interface{}{
		"token":     secret,
		"id":        t.ID,
		"name":      t.Name,
		"scopes":    t.Scopes,
		"createdAt": t.CreatedAt,
	}, http.StatusCreated)
}

// RevokeToken deletes a token by id (path) or id/name (body).
func (h *Layer) RevokeToken(w http.ResponseWriter, r *http.Request) {
	u := security.UserFromContext(r.Context())
	id := mux.Vars(r)["id"]
	if id == "" && r.ContentLength != 0 {
		var req struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		if err := api.DecodeJSON(r, &req); err == nil {
			id = strings.TrimSpace(req.ID)
			if id == "" {
				id = strings.TrimSpace(req.Name)
			}
		}
	}
	if id == "" {
		api.SendError(w, "token id or name required", http.StatusBadRequest)
		return
	}
	if err := h.security.RevokeAPIToken(r.Context(), u, id); err != nil {
		api.SendRepoError(w, err)
		return
	}
	h.logEvent(r, "token.revoke", id, true, "")
	api.SendJSON(w, map[string]string{"message": "token revoked"}, http.StatusOK)
}

func authSource(u *security.User) string {
	if u.AuthSource != "" {
		return u.AuthSource
	}
	return "local"
}
