// Package api holds HTTP helpers shared by the handler packages.
package api

import (
	"encoding/json"
	"errors"
	"net/http"

	"ladon/internal/repo"
	"ladon/internal/security"
)

// SendJSON writes v as JSON with the given status.
func SendJSON(w http.ResponseWriter, v interface{}, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// SendError writes a JSON error body.
func SendError(w http.ResponseWriter, message string, status int) {
	SendJSON(w, map[string]string{"error": message}, status)
}

// DecodeJSON reads a JSON body into v, limiting size to 10 MiB.
func DecodeJSON(r *http.Request, v interface{}) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 10<<20))
	return dec.Decode(v)
}

// SendRepoError maps repository and security errors to HTTP statuses.
func SendRepoError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, repo.ErrNotFound), errors.Is(err, repo.ErrRevision), errors.Is(err, repo.ErrFileMissing):
		SendError(w, err.Error(), http.StatusNotFound)
	case errors.Is(err, repo.ErrExists):
		SendError(w, err.Error(), http.StatusConflict)
	case errors.Is(err, repo.ErrInvalidName), errors.Is(err, repo.ErrInvalidPath), errors.Is(err, repo.ErrInvalidType):
		SendError(w, err.Error(), http.StatusBadRequest)
	case errors.Is(err, security.ErrUserNotFound), errors.Is(err, security.ErrGroupNotFound), errors.Is(err, security.ErrTokenNotFound):
		SendError(w, err.Error(), http.StatusNotFound)
	case errors.Is(err, security.ErrUserExists), errors.Is(err, security.ErrGroupExists):
		SendError(w, err.Error(), http.StatusConflict)
	case errors.Is(err, security.ErrInvalidName), errors.Is(err, security.ErrWeakPassword):
		SendError(w, err.Error(), http.StatusBadRequest)
	case errors.Is(err, security.ErrInvalidCredentials):
		SendError(w, err.Error(), http.StatusUnauthorized)
	case errors.Is(err, security.ErrUserDisabled):
		SendError(w, err.Error(), http.StatusForbidden)
	default:
		SendError(w, err.Error(), http.StatusInternalServerError)
	}
}
