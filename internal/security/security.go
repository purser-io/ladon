// Package security implements users, groups, API tokens, JWT sessions and
// request authorization.
package security

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// Scopes understood by Authorize.
const (
	ScopeRead   = "read"
	ScopeWrite  = "write"
	ScopeDelete = "delete"
	ScopeAdmin  = "admin"
)

// AllScopes is the ordered list of valid scopes.
var AllScopes = []string{ScopeRead, ScopeWrite, ScopeDelete, ScopeAdmin}

// Errors returned by the package.
var (
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrInvalidToken       = errors.New("invalid token")
	ErrTokenExpired       = errors.New("token expired")
	ErrUserNotFound       = errors.New("user not found")
	ErrUserExists         = errors.New("user already exists")
	ErrGroupNotFound      = errors.New("group not found")
	ErrGroupExists        = errors.New("group already exists")
	ErrTokenNotFound      = errors.New("token not found")
	ErrInvalidName        = errors.New("invalid name")
	ErrUserDisabled       = errors.New("user is disabled")
	ErrWeakPassword       = errors.New("password must be at least 8 characters")
)

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// User is an account. PasswordHash is never serialised to clients.
type User struct {
	ID           string    `json:"id"`
	Username     string    `json:"username"`
	Email        string    `json:"email"`
	PasswordHash string    `json:"-"`
	IsAdmin      bool      `json:"is_admin"`
	Disabled     bool      `json:"disabled"`
	Scopes       []string  `json:"scopes"`
	Groups       []string  `json:"groups"`
	CreatedAt    time.Time `json:"created_at"`
	LastLoginAt  time.Time `json:"last_login_at,omitempty"`
	// AuthSource is "local" (password) or "oidc" (single sign-on).
	AuthSource string `json:"auth_source,omitempty"`
	// ScopesLocked is set on users resolved from an API token: Scopes is
	// already the final, capped set and group permissions must not widen it.
	ScopesLocked bool `json:"-"`
}

// InGroup reports whether the user is a member of the named group.
func (u *User) InGroup(name string) bool {
	if u == nil {
		return false
	}
	return contains(u.Groups, name)
}

// InAnyGroup reports whether the user belongs to at least one of groups.
func (u *User) InAnyGroup(groups []string) bool {
	for _, g := range groups {
		if u.InGroup(g) {
			return true
		}
	}
	return false
}

// Group is a named set of users carrying extra permissions.
type Group struct {
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	Members     []string  `json:"members"`
	Permissions []string  `json:"permissions"`
	CreatedAt   time.Time `json:"created_at"`
}

// APIToken is a long-lived bearer token. Only its hash is stored.
type APIToken struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	UserID     string    `json:"user_id"`
	Hash       string    `json:"hash"`
	Scopes     []string  `json:"scopes"`
	CreatedAt  time.Time `json:"created_at"`
	LastUsedAt time.Time `json:"last_used_at,omitempty"`
}

// Store persists users, groups and tokens.
type Store interface {
	GetUserByUsername(ctx context.Context, username string) (*User, error)
	GetUserByID(ctx context.Context, id string) (*User, error)
	CreateUser(ctx context.Context, user *User) error
	UpdateUser(ctx context.Context, user *User) error
	DeleteUser(ctx context.Context, id string) error
	ListUsers(ctx context.Context) ([]*User, error)

	GetGroup(ctx context.Context, name string) (*Group, error)
	CreateGroup(ctx context.Context, group *Group) error
	UpdateGroup(ctx context.Context, group *Group) error
	DeleteGroup(ctx context.Context, name string) error
	ListGroups(ctx context.Context) ([]*Group, error)

	GetTokenByHash(ctx context.Context, hash string) (*APIToken, error)
	CreateToken(ctx context.Context, token *APIToken) error
	UpdateToken(ctx context.Context, token *APIToken) error
	DeleteToken(ctx context.Context, id string) error
	ListTokens(ctx context.Context, userID string) ([]*APIToken, error)
}

// Config tunes the Manager.
type Config struct {
	JWTSecret          string
	JWTExpiry          time.Duration
	PasswordCost       int
	AllowAnonymousRead bool
}

// Manager is the authentication and authorization service.
type Manager struct {
	store Store
	cfg   Config
}

// NewManager validates cfg and returns a Manager.
func NewManager(store Store, cfg Config) (*Manager, error) {
	if cfg.JWTSecret == "" {
		return nil, errors.New("JWT secret must not be empty")
	}
	if cfg.JWTExpiry <= 0 {
		cfg.JWTExpiry = 24 * time.Hour
	}
	if cfg.PasswordCost < bcrypt.MinCost || cfg.PasswordCost > bcrypt.MaxCost {
		cfg.PasswordCost = bcrypt.DefaultCost
	}
	return &Manager{store: store, cfg: cfg}, nil
}

// Config returns the active configuration.
func (m *Manager) Config() Config { return m.cfg }

// Store exposes the backing store.
func (m *Manager) Store() Store { return m.store }

// EnsureAdmin creates the bootstrap admin when no users exist. It returns
// true when a user was created.
func (m *Manager) EnsureAdmin(ctx context.Context, username, password string) (bool, error) {
	users, err := m.store.ListUsers(ctx)
	if err != nil {
		return false, err
	}
	if len(users) > 0 {
		return false, nil
	}
	_, err = m.CreateUser(ctx, CreateUserParams{
		Username: username,
		Email:    username + "@localhost",
		Password: password,
		IsAdmin:  true,
		Scopes:   []string{ScopeRead, ScopeWrite, ScopeDelete, ScopeAdmin},
	})
	if err != nil {
		return false, err
	}
	return true, nil
}

// CreateUserParams are the inputs for CreateUser.
type CreateUserParams struct {
	Username string
	Email    string
	Password string
	IsAdmin  bool
	Disabled bool
	Scopes   []string
	Groups   []string
}

// CreateUser adds a user, hashing the password.
func (m *Manager) CreateUser(ctx context.Context, p CreateUserParams) (*User, error) {
	if !nameRe.MatchString(p.Username) {
		return nil, ErrInvalidName
	}
	if len(p.Password) < 8 {
		return nil, ErrWeakPassword
	}
	if _, err := m.store.GetUserByUsername(ctx, p.Username); err == nil {
		return nil, ErrUserExists
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(p.Password), m.cfg.PasswordCost)
	if err != nil {
		return nil, err
	}
	scopes := normaliseScopes(p.Scopes)
	if len(scopes) == 0 {
		scopes = []string{ScopeRead}
	}
	u := &User{
		ID:           p.Username,
		Username:     p.Username,
		Email:        p.Email,
		PasswordHash: string(hash),
		IsAdmin:      p.IsAdmin,
		Disabled:     p.Disabled,
		Scopes:       scopes,
		Groups:       []string{},
		CreatedAt:    time.Now().UTC(),
	}
	if err := m.store.CreateUser(ctx, u); err != nil {
		return nil, err
	}
	for _, g := range p.Groups {
		if err := m.AddUserToGroup(ctx, u.Username, g); err != nil && !errors.Is(err, ErrGroupNotFound) {
			return nil, err
		}
	}
	return m.store.GetUserByUsername(ctx, u.Username)
}

// UpdateUserParams are optional changes applied by UpdateUser.
type UpdateUserParams struct {
	Email    *string
	Password *string
	IsAdmin  *bool
	Disabled *bool
	Scopes   []string
	Groups   []string // when non-nil, replaces group membership
}

// UpdateUser applies p to the named user.
func (m *Manager) UpdateUser(ctx context.Context, username string, p UpdateUserParams) (*User, error) {
	u, err := m.store.GetUserByUsername(ctx, username)
	if err != nil {
		return nil, err
	}
	if p.Email != nil {
		u.Email = *p.Email
	}
	if p.Password != nil && *p.Password != "" {
		if len(*p.Password) < 8 {
			return nil, ErrWeakPassword
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(*p.Password), m.cfg.PasswordCost)
		if err != nil {
			return nil, err
		}
		u.PasswordHash = string(hash)
	}
	if p.IsAdmin != nil {
		u.IsAdmin = *p.IsAdmin
	}
	if p.Disabled != nil {
		u.Disabled = *p.Disabled
	}
	if p.Scopes != nil {
		u.Scopes = normaliseScopes(p.Scopes)
	}
	if err := m.store.UpdateUser(ctx, u); err != nil {
		return nil, err
	}
	if p.Groups != nil {
		current, _ := m.store.GetUserByUsername(ctx, username)
		for _, g := range current.Groups {
			if !contains(p.Groups, g) {
				_ = m.RemoveUserFromGroup(ctx, username, g)
			}
		}
		for _, g := range p.Groups {
			if err := m.AddUserToGroup(ctx, username, g); err != nil && !errors.Is(err, ErrGroupNotFound) {
				return nil, err
			}
		}
	}
	return m.store.GetUserByUsername(ctx, username)
}

// DeleteUser removes a user and their tokens and group memberships.
func (m *Manager) DeleteUser(ctx context.Context, username string) error {
	u, err := m.store.GetUserByUsername(ctx, username)
	if err != nil {
		return err
	}
	for _, g := range u.Groups {
		_ = m.RemoveUserFromGroup(ctx, username, g)
	}
	tokens, _ := m.store.ListTokens(ctx, u.ID)
	for _, t := range tokens {
		_ = m.store.DeleteToken(ctx, t.ID)
	}
	return m.store.DeleteUser(ctx, u.ID)
}

// CreateGroup adds a group.
func (m *Manager) CreateGroup(ctx context.Context, name, description string, permissions []string) (*Group, error) {
	if !nameRe.MatchString(name) {
		return nil, ErrInvalidName
	}
	g := &Group{
		Name:        name,
		Description: description,
		Members:     []string{},
		Permissions: normaliseScopes(permissions),
		CreatedAt:   time.Now().UTC(),
	}
	if err := m.store.CreateGroup(ctx, g); err != nil {
		return nil, err
	}
	return g, nil
}

// UpdateGroup changes description and permissions.
func (m *Manager) UpdateGroup(ctx context.Context, name string, description *string, permissions []string) (*Group, error) {
	g, err := m.store.GetGroup(ctx, name)
	if err != nil {
		return nil, err
	}
	if description != nil {
		g.Description = *description
	}
	if permissions != nil {
		g.Permissions = normaliseScopes(permissions)
	}
	if err := m.store.UpdateGroup(ctx, g); err != nil {
		return nil, err
	}
	return g, nil
}

// DeleteGroup removes a group and its memberships.
func (m *Manager) DeleteGroup(ctx context.Context, name string) error {
	g, err := m.store.GetGroup(ctx, name)
	if err != nil {
		return err
	}
	for _, member := range g.Members {
		if u, err := m.store.GetUserByUsername(ctx, member); err == nil {
			u.Groups = remove(u.Groups, name)
			_ = m.store.UpdateUser(ctx, u)
		}
	}
	return m.store.DeleteGroup(ctx, name)
}

// AddUserToGroup links a user and group.
func (m *Manager) AddUserToGroup(ctx context.Context, username, group string) error {
	u, err := m.store.GetUserByUsername(ctx, username)
	if err != nil {
		return err
	}
	g, err := m.store.GetGroup(ctx, group)
	if err != nil {
		return err
	}
	if !contains(g.Members, username) {
		g.Members = append(g.Members, username)
		sort.Strings(g.Members)
		if err := m.store.UpdateGroup(ctx, g); err != nil {
			return err
		}
	}
	if !contains(u.Groups, group) {
		u.Groups = append(u.Groups, group)
		sort.Strings(u.Groups)
		return m.store.UpdateUser(ctx, u)
	}
	return nil
}

// RemoveUserFromGroup unlinks a user and group.
func (m *Manager) RemoveUserFromGroup(ctx context.Context, username, group string) error {
	u, err := m.store.GetUserByUsername(ctx, username)
	if err != nil {
		return err
	}
	g, err := m.store.GetGroup(ctx, group)
	if err != nil {
		return err
	}
	g.Members = remove(g.Members, username)
	if err := m.store.UpdateGroup(ctx, g); err != nil {
		return err
	}
	u.Groups = remove(u.Groups, group)
	return m.store.UpdateUser(ctx, u)
}

// EffectiveScopes merges a user's own scopes with those of their groups.
func (m *Manager) EffectiveScopes(ctx context.Context, u *User) []string {
	if u == nil {
		if m.cfg.AllowAnonymousRead {
			return []string{ScopeRead}
		}
		return nil
	}
	if u.IsAdmin {
		return append([]string{}, AllScopes...)
	}
	if u.ScopesLocked {
		return append([]string{}, u.Scopes...)
	}
	set := map[string]bool{}
	for _, s := range u.Scopes {
		set[s] = true
	}
	for _, gname := range u.Groups {
		if g, err := m.store.GetGroup(ctx, gname); err == nil {
			for _, p := range g.Permissions {
				set[p] = true
			}
		}
	}
	var out []string
	for _, s := range AllScopes {
		if set[s] {
			out = append(out, s)
		}
	}
	return out
}

// Authorize reports whether u (nil for anonymous) may perform action.
func (m *Manager) Authorize(ctx context.Context, u *User, action string) bool {
	if u != nil && u.Disabled {
		return false
	}
	if u != nil && u.IsAdmin {
		return true
	}
	for _, s := range m.EffectiveScopes(ctx, u) {
		if s == action {
			return true
		}
	}
	return false
}

// Login verifies credentials and returns a session JWT.
func (m *Manager) Login(ctx context.Context, username, password string) (string, *User, error) {
	u, err := m.store.GetUserByUsername(ctx, username)
	if err != nil {
		// Burn time so missing users are not distinguishable by latency.
		bcrypt.CompareHashAndPassword([]byte("$2a$10$7EqJtq98hPqEX7fNZaFWoOaT1Hc0iWZ3n1yoeI4Y4Q8IWk3k3q3Dq"), []byte(password))
		return "", nil, ErrInvalidCredentials
	}
	if u.PasswordHash == "" {
		return "", nil, ErrInvalidCredentials
	}
	if err := bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)); err != nil {
		return "", nil, ErrInvalidCredentials
	}
	if u.Disabled {
		return "", nil, ErrUserDisabled
	}
	u.LastLoginAt = time.Now().UTC()
	if err := m.store.UpdateUser(ctx, u); err != nil {
		return "", nil, err
	}
	return m.IssueJWT(u), u, nil
}

// IssueJWT signs a session token for u.
func (m *Manager) IssueJWT(u *User) string {
	return signJWT(u.ID, m.cfg.JWTSecret, m.cfg.JWTExpiry)
}

// ValidateToken resolves a bearer token (JWT session or API token) to a user.
func (m *Manager) ValidateToken(ctx context.Context, token string) (*User, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, ErrInvalidToken
	}
	if strings.HasPrefix(token, apiTokenPrefix) {
		return m.validateAPIToken(ctx, token)
	}
	userID, err := verifyJWT(token, m.cfg.JWTSecret)
	if err != nil {
		return nil, err
	}
	u, err := m.store.GetUserByID(ctx, userID)
	if err != nil {
		return nil, ErrInvalidToken
	}
	if u.Disabled {
		return nil, ErrUserDisabled
	}
	return u, nil
}

const apiTokenPrefix = "hf_"

func hashToken(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// CreateAPIToken mints a new API token for u. The plaintext is returned
// once and never stored.
func (m *Manager) CreateAPIToken(ctx context.Context, u *User, name string, scopes []string) (string, *APIToken, error) {
	if name == "" {
		name = "token"
	}
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, err
	}
	secret := apiTokenPrefix + hex.EncodeToString(raw)
	scopes = normaliseScopes(scopes)
	if len(scopes) == 0 {
		scopes = []string{ScopeRead, ScopeWrite}
	}
	// A token can never exceed the scopes of its owner.
	allowed := m.EffectiveScopes(ctx, u)
	var granted []string
	for _, s := range scopes {
		if contains(allowed, s) {
			granted = append(granted, s)
		}
	}
	idRaw := make([]byte, 8)
	rand.Read(idRaw)
	t := &APIToken{
		ID:        hex.EncodeToString(idRaw),
		Name:      name,
		UserID:    u.ID,
		Hash:      hashToken(secret),
		Scopes:    granted,
		CreatedAt: time.Now().UTC(),
	}
	if err := m.store.CreateToken(ctx, t); err != nil {
		return "", nil, err
	}
	return secret, t, nil
}

// ListAPITokens returns u's tokens.
func (m *Manager) ListAPITokens(ctx context.Context, u *User) ([]*APIToken, error) {
	return m.store.ListTokens(ctx, u.ID)
}

// RevokeAPIToken deletes a token owned by u, matched by id or name.
func (m *Manager) RevokeAPIToken(ctx context.Context, u *User, idOrName string) error {
	tokens, err := m.store.ListTokens(ctx, u.ID)
	if err != nil {
		return err
	}
	for _, t := range tokens {
		if t.ID == idOrName || t.Name == idOrName {
			return m.store.DeleteToken(ctx, t.ID)
		}
	}
	return ErrTokenNotFound
}

func (m *Manager) validateAPIToken(ctx context.Context, secret string) (*User, error) {
	t, err := m.store.GetTokenByHash(ctx, hashToken(secret))
	if err != nil {
		return nil, ErrInvalidToken
	}
	u, err := m.store.GetUserByID(ctx, t.UserID)
	if err != nil {
		return nil, ErrInvalidToken
	}
	if u.Disabled {
		return nil, ErrUserDisabled
	}
	t.LastUsedAt = time.Now().UTC()
	_ = m.store.UpdateToken(ctx, t)
	// The token caps the user's effective scopes; group membership is kept
	// so per-repository group restrictions still apply.
	scoped := *u
	scoped.IsAdmin = u.IsAdmin && contains(t.Scopes, ScopeAdmin)
	effective := m.EffectiveScopes(ctx, u)
	scoped.Scopes = []string{}
	for _, s := range t.Scopes {
		if contains(effective, s) {
			scoped.Scopes = append(scoped.Scopes, s)
		}
	}
	scoped.ScopesLocked = true
	return &scoped, nil
}

// --- JWT -------------------------------------------------------------------

type jwtClaims struct {
	Sub string `json:"sub"`
	Exp int64  `json:"exp"`
	Iat int64  `json:"iat"`
}

func signJWT(subject, secret string, expiry time.Duration) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	now := time.Now()
	payload, _ := json.Marshal(jwtClaims{Sub: subject, Exp: now.Add(expiry).Unix(), Iat: now.Unix()})
	body := header + "." + base64.RawURLEncoding.EncodeToString(payload)
	return body + "." + sign(body, secret)
}

func sign(input, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(input))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func verifyJWT(token, secret string) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", ErrInvalidToken
	}
	expected := sign(parts[0]+"."+parts[1], secret)
	if subtle.ConstantTimeCompare([]byte(expected), []byte(parts[2])) != 1 {
		return "", ErrInvalidToken
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", ErrInvalidToken
	}
	var claims jwtClaims
	if err := json.Unmarshal(payload, &claims); err != nil || claims.Sub == "" {
		return "", ErrInvalidToken
	}
	if time.Now().Unix() > claims.Exp {
		return "", ErrTokenExpired
	}
	return claims.Sub, nil
}

// --- helpers ---------------------------------------------------------------

func normaliseScopes(in []string) []string {
	set := map[string]bool{}
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "*" {
			for _, a := range AllScopes {
				set[a] = true
			}
			continue
		}
		if contains(AllScopes, s) {
			set[s] = true
		}
	}
	out := []string{}
	for _, s := range AllScopes {
		if set[s] {
			out = append(out, s)
		}
	}
	return out
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

func remove(list []string, v string) []string {
	out := list[:0]
	for _, s := range list {
		if s != v {
			out = append(out, s)
		}
	}
	return out
}

// String implements fmt.Stringer without leaking the password hash.
func (u *User) String() string {
	return fmt.Sprintf("User(%s admin=%v)", u.Username, u.IsAdmin)
}

// --- signed grants ---------------------------------------------------------
//
// Grants are short-lived HMAC tokens bound to a subject (for example an LFS
// object id). They let the server hand out URLs that a client can use
// without an Authorization header, mirroring pre-signed upload URLs.

// SignGrant returns a grant for subject valid for ttl.
func (m *Manager) SignGrant(subject string, ttl time.Duration) string {
	exp := time.Now().Add(ttl).Unix()
	body := fmt.Sprintf("%d", exp)
	return body + "." + sign(subject+"|"+body, m.cfg.JWTSecret)
}

// VerifyGrant checks a grant produced by SignGrant for subject.
func (m *Manager) VerifyGrant(subject, grant string) error {
	parts := strings.SplitN(grant, ".", 2)
	if len(parts) != 2 {
		return ErrInvalidToken
	}
	expected := sign(subject+"|"+parts[0], m.cfg.JWTSecret)
	if subtle.ConstantTimeCompare([]byte(expected), []byte(parts[1])) != 1 {
		return ErrInvalidToken
	}
	var exp int64
	if _, err := fmt.Sscanf(parts[0], "%d", &exp); err != nil {
		return ErrInvalidToken
	}
	if time.Now().Unix() > exp {
		return ErrTokenExpired
	}
	return nil
}

// ExternalUser describes an identity asserted by an external identity
// provider (OIDC). Groups are IdP group names.
type ExternalUser struct {
	Username string
	Email    string
	Groups   []string
	IsAdmin  *bool // nil leaves the current flag untouched
	// SyncGroups replaces the local membership with Groups (creating
	// missing local groups); otherwise Groups are only added.
	SyncGroups bool
	// AutoCreate allows creating the account when it does not exist.
	AutoCreate bool
}

// ErrSSOUserUnknown is returned when auto-creation is off and the user
// does not exist locally.
var ErrSSOUserUnknown = errors.New("no local account for this identity")

// SanitiseUsername maps an IdP username onto the local username rules.
func SanitiseUsername(in string) string {
	in = strings.ToLower(strings.TrimSpace(in))
	var b strings.Builder
	for _, r := range in {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		case r == '@':
			// keep the local part of an email-style name
			return SanitiseUsername(b.String())
		default:
			b.WriteRune('-')
		}
	}
	out := strings.Trim(b.String(), "._-")
	if len(out) > 64 {
		out = out[:64]
	}
	return out
}

// LoginExternal creates or updates the local account for an external
// identity and issues a session token.
func (m *Manager) LoginExternal(ctx context.Context, ext ExternalUser) (string, *User, error) {
	username := SanitiseUsername(ext.Username)
	if !nameRe.MatchString(username) {
		return "", nil, ErrInvalidName
	}
	u, err := m.store.GetUserByUsername(ctx, username)
	if err != nil {
		if !ext.AutoCreate {
			return "", nil, ErrSSOUserUnknown
		}
		u = &User{
			ID:         username,
			Username:   username,
			Email:      ext.Email,
			Scopes:     []string{ScopeRead, ScopeWrite},
			Groups:     []string{},
			CreatedAt:  time.Now().UTC(),
			AuthSource: "oidc",
		}
		if ext.IsAdmin != nil {
			u.IsAdmin = *ext.IsAdmin
		}
		if err := m.store.CreateUser(ctx, u); err != nil {
			return "", nil, err
		}
	} else {
		if ext.Email != "" {
			u.Email = ext.Email
		}
		if ext.IsAdmin != nil {
			u.IsAdmin = *ext.IsAdmin
		}
		if u.AuthSource == "" && u.PasswordHash == "" {
			u.AuthSource = "oidc"
		}
	}
	if u.Disabled {
		return "", nil, ErrUserDisabled
	}
	u.LastLoginAt = time.Now().UTC()
	if err := m.store.UpdateUser(ctx, u); err != nil {
		return "", nil, err
	}
	if ext.SyncGroups {
		current, _ := m.store.GetUserByUsername(ctx, username)
		for _, g := range current.Groups {
			if !contains(ext.Groups, g) {
				_ = m.RemoveUserFromGroup(ctx, username, g)
			}
		}
	}
	for _, g := range ext.Groups {
		if _, err := m.store.GetGroup(ctx, g); err != nil {
			if !ext.SyncGroups {
				continue // only sync mode creates groups
			}
			if _, err := m.CreateGroup(ctx, g, "Synced from identity provider", nil); err != nil {
				continue
			}
		}
		_ = m.AddUserToGroup(ctx, username, g)
	}
	u, err = m.store.GetUserByUsername(ctx, username)
	if err != nil {
		return "", nil, err
	}
	return m.IssueJWT(u), u, nil
}
