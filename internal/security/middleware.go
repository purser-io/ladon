package security

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

type ctxKey int

const userKey ctxKey = iota

// UserFromContext returns the authenticated user, or nil for anonymous.
func UserFromContext(ctx context.Context) *User {
	u, _ := ctx.Value(userKey).(*User)
	return u
}

// WithUser stores u in ctx (used by tests).
func WithUser(ctx context.Context, u *User) context.Context {
	return context.WithValue(ctx, userKey, u)
}

// Middleware resolves the bearer token on every request. Requests with a
// malformed or expired token are rejected; requests with no token continue
// as anonymous and are gated by Require.
func (m *Manager) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := bearer(r)
		if token == "" {
			next.ServeHTTP(w, r)
			return
		}
		u, err := m.ValidateToken(r.Context(), token)
		if err != nil {
			status := http.StatusUnauthorized
			msg := "invalid or expired token"
			if errors.Is(err, ErrUserDisabled) {
				status = http.StatusForbidden
				msg = "user is disabled"
			}
			w.Header().Set("WWW-Authenticate", `Bearer realm="ladon"`)
			writeJSONError(w, msg, status)
			return
		}
		next.ServeHTTP(w, r.WithContext(WithUser(r.Context(), u)))
	})
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(strings.ToLower(h), "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	if strings.HasPrefix(strings.ToLower(h), "basic ") {
		// huggingface-cli may send basic auth with the token as password.
		if _, pw, ok := r.BasicAuth(); ok {
			return pw
		}
	}
	return r.URL.Query().Get("token")
}

// Require wraps h so that only callers authorized for action reach it.
func (m *Manager) Require(action string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u := UserFromContext(r.Context())
		if m.Authorize(r.Context(), u, action) {
			h(w, r)
			return
		}
		if u == nil {
			w.Header().Set("WWW-Authenticate", `Bearer realm="ladon"`)
			writeJSONError(w, "authentication required", http.StatusUnauthorized)
			return
		}
		writeJSONError(w, "insufficient permissions", http.StatusForbidden)
	}
}

// RequireUser allows any authenticated, enabled user.
func (m *Manager) RequireUser(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u := UserFromContext(r.Context())
		if u == nil {
			w.Header().Set("WWW-Authenticate", `Bearer realm="ladon"`)
			writeJSONError(w, "authentication required", http.StatusUnauthorized)
			return
		}
		if u.Disabled {
			writeJSONError(w, "user is disabled", http.StatusForbidden)
			return
		}
		h(w, r)
	}
}

// RequireAdmin allows only administrators.
func (m *Manager) RequireAdmin(h http.HandlerFunc) http.HandlerFunc {
	return m.Require(ScopeAdmin, h)
}

func writeJSONError(w http.ResponseWriter, msg string, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
