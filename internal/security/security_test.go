package security

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func newManager(t *testing.T, anonymousRead bool) *Manager {
	t.Helper()
	store, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(store, Config{JWTSecret: "test-secret", JWTExpiry: time.Hour, PasswordCost: 4, AllowAnonymousRead: anonymousRead})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestBootstrapAdminAndLogin(t *testing.T) {
	m := newManager(t, true)
	ctx := context.Background()
	created, err := m.EnsureAdmin(ctx, "admin", "admin123")
	if err != nil || !created {
		t.Fatalf("EnsureAdmin = %v, %v", created, err)
	}
	created, _ = m.EnsureAdmin(ctx, "admin", "other")
	if created {
		t.Fatal("second EnsureAdmin should be a no-op")
	}
	if _, _, err := m.Login(ctx, "admin", "wrong"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials, got %v", err)
	}
	if _, _, err := m.Login(ctx, "nobody", "x"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials, got %v", err)
	}
	token, u, err := m.Login(ctx, "admin", "admin123")
	if err != nil || !u.IsAdmin {
		t.Fatalf("login failed: %v", err)
	}
	got, err := m.ValidateToken(ctx, token)
	if err != nil || got.Username != "admin" {
		t.Fatalf("ValidateToken = %v, %v", got, err)
	}
}

func TestJWTSignatureIsVerified(t *testing.T) {
	m := newManager(t, true)
	ctx := context.Background()
	m.EnsureAdmin(ctx, "admin", "admin123")
	token, _, _ := m.Login(ctx, "admin", "admin123")

	parts := strings.Split(token, ".")
	// Tamper with the signature.
	tampered := parts[0] + "." + parts[1] + "." + strings.Repeat("A", len(parts[2]))
	if _, err := m.ValidateToken(ctx, tampered); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("tampered signature accepted: %v", err)
	}
	// Token signed with a different secret.
	other := signJWT("admin", "other-secret", time.Hour)
	if _, err := m.ValidateToken(ctx, other); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("foreign token accepted: %v", err)
	}
	// Expired token.
	expired := signJWT("admin", "test-secret", -time.Minute)
	if _, err := m.ValidateToken(ctx, expired); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expired token accepted: %v", err)
	}
}

func TestAPITokens(t *testing.T) {
	m := newManager(t, true)
	ctx := context.Background()
	m.EnsureAdmin(ctx, "admin", "admin123")
	admin, _ := m.store.GetUserByUsername(ctx, "admin")

	secret, tok, err := m.CreateAPIToken(ctx, admin, "ci", []string{"read", "write"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(secret, "hf_") {
		t.Fatalf("unexpected token format %q", secret)
	}
	u, err := m.ValidateToken(ctx, secret)
	if err != nil {
		t.Fatal(err)
	}
	if m.Authorize(ctx, u, ScopeAdmin) {
		t.Fatal("read/write token must not grant admin")
	}
	if !m.Authorize(ctx, u, ScopeWrite) {
		t.Fatal("token should grant write")
	}
	list, _ := m.ListAPITokens(ctx, admin)
	if len(list) != 1 || list[0].ID != tok.ID {
		t.Fatalf("unexpected token list %+v", list)
	}
	if err := m.RevokeAPIToken(ctx, admin, "ci"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ValidateToken(ctx, secret); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("revoked token still valid: %v", err)
	}
}

func TestAuthorizeAndGroups(t *testing.T) {
	m := newManager(t, false)
	ctx := context.Background()
	if m.Authorize(ctx, nil, ScopeRead) {
		t.Fatal("anonymous read should be denied when disabled")
	}
	m2 := newManager(t, true)
	if !m2.Authorize(ctx, nil, ScopeRead) || m2.Authorize(ctx, nil, ScopeWrite) {
		t.Fatal("anonymous should read but not write")
	}

	viewer, err := m2.CreateUser(ctx, CreateUserParams{Username: "vic", Email: "v@x", Password: "password1", Scopes: []string{"read"}})
	if err != nil {
		t.Fatal(err)
	}
	if m2.Authorize(ctx, viewer, ScopeWrite) {
		t.Fatal("viewer must not write")
	}
	if _, err := m2.CreateGroup(ctx, "devs", "developers", []string{"write", "delete"}); err != nil {
		t.Fatal(err)
	}
	if err := m2.AddUserToGroup(ctx, "vic", "devs"); err != nil {
		t.Fatal(err)
	}
	viewer, _ = m2.store.GetUserByUsername(ctx, "vic")
	if !m2.Authorize(ctx, viewer, ScopeDelete) {
		t.Fatal("group permissions not applied")
	}
	if err := m2.DeleteGroup(ctx, "devs"); err != nil {
		t.Fatal(err)
	}
	viewer, _ = m2.store.GetUserByUsername(ctx, "vic")
	if len(viewer.Groups) != 0 || m2.Authorize(ctx, viewer, ScopeDelete) {
		t.Fatal("group deletion did not revoke membership")
	}

	disabled := true
	if _, err := m2.UpdateUser(ctx, "vic", UpdateUserParams{Disabled: &disabled}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m2.Login(ctx, "vic", "password1"); !errors.Is(err, ErrUserDisabled) {
		t.Fatalf("disabled user logged in: %v", err)
	}
	if _, err := m2.CreateUser(ctx, CreateUserParams{Username: "weak", Password: "short"}); !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("weak password accepted: %v", err)
	}
}

func TestStorePersists(t *testing.T) {
	dir := t.TempDir()
	store, _ := NewFileStore(dir)
	m, _ := NewManager(store, Config{JWTSecret: "s", PasswordCost: 4})
	ctx := context.Background()
	m.EnsureAdmin(ctx, "admin", "admin123")
	m.CreateGroup(ctx, "g", "", []string{"read"})
	admin, _ := store.GetUserByUsername(ctx, "admin")
	m.CreateAPIToken(ctx, admin, "t", nil)

	reloaded, err := NewFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	users, _ := reloaded.ListUsers(ctx)
	groups, _ := reloaded.ListGroups(ctx)
	tokens, _ := reloaded.ListTokens(ctx, "admin")
	if len(users) != 1 || len(groups) != 1 || len(tokens) != 1 {
		t.Fatalf("reload lost data: users=%d groups=%d tokens=%d", len(users), len(groups), len(tokens))
	}
	if users[0].PasswordHash == "" {
		t.Fatal("password hash not persisted")
	}
}
