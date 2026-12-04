// Package oidc implements OpenID Connect login (authorization code flow
// with PKCE) against providers such as Keycloak and Authentik, using
// only the standard library. Configuration is stored on disk and edited
// by administrators at runtime.
package oidc

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"ladon/internal/lockfile"
)

// Providers with presets.
const (
	ProviderKeycloak  = "keycloak"
	ProviderAuthentik = "authentik"
	ProviderGeneric   = "generic"
)

// Config is the administrator-editable OIDC configuration.
type Config struct {
	Enabled      bool   `json:"enabled"`
	Provider     string `json:"provider"`    // keycloak | authentik | generic
	DisplayName  string `json:"displayName"` // button label on the login page
	IssuerURL    string `json:"issuerUrl"`   // discovery base, e.g. https://kc/realms/main
	ClientID     string `json:"clientId"`
	ClientSecret string `json:"clientSecret,omitempty"`
	Scopes       string `json:"scopes"` // space separated; "openid" is always added
	// UIURL is where users land after login (the web UI origin). Empty
	// means the origin the login request came from.
	UIURL string `json:"uiUrl"`

	UsernameClaim string `json:"usernameClaim"` // default preferred_username
	EmailClaim    string `json:"emailClaim"`    // default email
	GroupsClaim   string `json:"groupsClaim"`   // dotted path, default groups
	// AdminGroups: members of any of these IdP groups become administrators.
	AdminGroups []string `json:"adminGroups"`
	// DefaultGroups are local groups every SSO user is added to.
	DefaultGroups []string `json:"defaultGroups"`
	// SyncGroups replaces local group membership with the IdP's groups on
	// every login (local groups that do not exist are created).
	SyncGroups bool `json:"syncGroups"`
	// AutoCreateUsers creates accounts on first login. When false only
	// pre-existing users may sign in through the IdP.
	AutoCreateUsers bool `json:"autoCreateUsers"`
	// AllowPasswordLogin keeps the username/password form. When false
	// only administrators may still log in with a password (break-glass).
	AllowPasswordLogin bool `json:"allowPasswordLogin"`
	// InsecureSkipVerify disables TLS verification towards the IdP.
	InsecureSkipVerify bool `json:"insecureSkipVerify"`

	UpdatedAt time.Time `json:"updatedAt"`
}

// Defaults returns the configuration used before an administrator sets one.
func Defaults() Config {
	return Config{
		Provider:           ProviderGeneric,
		Scopes:             "openid profile email",
		UsernameClaim:      "preferred_username",
		EmailClaim:         "email",
		GroupsClaim:        "groups",
		AdminGroups:        []string{},
		DefaultGroups:      []string{},
		AutoCreateUsers:    true,
		AllowPasswordLogin: true,
	}
}

// ErrInvalid marks validation failures.
var ErrInvalid = errors.New("invalid oidc configuration")

// Normalise fills defaults and validates.
func (c *Config) Normalise() error {
	c.Provider = strings.ToLower(strings.TrimSpace(c.Provider))
	switch c.Provider {
	case "":
		c.Provider = ProviderGeneric
	case ProviderKeycloak, ProviderAuthentik, ProviderGeneric:
	default:
		return fmt.Errorf("%w: provider must be keycloak, authentik or generic", ErrInvalid)
	}
	c.IssuerURL = strings.TrimSpace(c.IssuerURL)
	c.ClientID = strings.TrimSpace(c.ClientID)
	c.UIURL = strings.TrimRight(strings.TrimSpace(c.UIURL), "/")
	c.DisplayName = strings.TrimSpace(c.DisplayName)
	if c.UsernameClaim == "" {
		c.UsernameClaim = "preferred_username"
	}
	if c.EmailClaim == "" {
		c.EmailClaim = "email"
	}
	if c.GroupsClaim == "" {
		c.GroupsClaim = "groups"
	}
	scopes := map[string]bool{"openid": true}
	for _, s := range strings.Fields(c.Scopes) {
		scopes[s] = true
	}
	ordered := []string{"openid"}
	for _, s := range strings.Fields(c.Scopes) {
		if s != "openid" && scopes[s] {
			ordered = append(ordered, s)
			scopes[s] = false
		}
	}
	c.Scopes = strings.Join(ordered, " ")
	if c.AdminGroups == nil {
		c.AdminGroups = []string{}
	}
	if c.DefaultGroups == nil {
		c.DefaultGroups = []string{}
	}
	if c.Enabled {
		u, err := url.Parse(c.IssuerURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("%w: issuer URL must be an absolute http(s) URL", ErrInvalid)
		}
		if c.ClientID == "" {
			return fmt.Errorf("%w: client ID is required", ErrInvalid)
		}
	}
	if c.UIURL != "" {
		u, err := url.Parse(c.UIURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("%w: UI URL must be an absolute http(s) URL", ErrInvalid)
		}
	}
	return nil
}

// Label is the login button text: DisplayName or a provider preset.
func (c Config) Label() string {
	if c.DisplayName != "" {
		return c.DisplayName
	}
	switch c.Provider {
	case ProviderKeycloak:
		return "Sign in with Keycloak"
	case ProviderAuthentik:
		return "Sign in with Authentik"
	}
	return "Single sign-on"
}

// Public returns the config without secrets, for administrators.
func (c Config) Public() map[string]interface{} {
	raw, _ := json.Marshal(c)
	var m map[string]interface{}
	_ = json.Unmarshal(raw, &m)
	delete(m, "clientSecret")
	m["clientSecretSet"] = c.ClientSecret != ""
	m["label"] = c.Label()
	return m
}

// Store persists the configuration at <dir>/oidc.json and reloads it
// when another replica changes the file.
type Store struct {
	path  string
	mu    sync.Mutex
	cfg   Config
	stamp string
}

// NewStore loads or initialises the store.
func NewStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	s := &Store{path: filepath.Join(dir, "oidc.json")}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) fileStamp() string {
	st, err := os.Stat(s.path)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%d:%d", st.ModTime().UnixNano(), st.Size())
}

func (s *Store) load() error {
	s.cfg = Defaults()
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			s.stamp = ""
			return nil
		}
		return err
	}
	cfg := Defaults()
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return fmt.Errorf("oidc.json: %w", err)
	}
	if err := cfg.Normalise(); err != nil {
		return fmt.Errorf("oidc.json: %w", err)
	}
	s.cfg = cfg
	s.stamp = s.fileStamp()
	return nil
}

// Get returns a copy of the current configuration.
func (s *Store) Get() Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stamp != s.fileStamp() {
		_ = s.load()
	}
	cp := s.cfg
	cp.AdminGroups = append([]string{}, s.cfg.AdminGroups...)
	cp.DefaultGroups = append([]string{}, s.cfg.DefaultGroups...)
	return cp
}

// Put validates and saves cfg. An empty ClientSecret keeps the stored one.
func (s *Store) Put(cfg Config) (Config, error) {
	unlock, err := lockfile.Lock(filepath.Join(filepath.Dir(s.path), ".locks", "oidc.lock"))
	if err == nil {
		defer unlock()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stamp != s.fileStamp() {
		if err := s.load(); err != nil {
			return Config{}, err
		}
	}
	if cfg.ClientSecret == "" {
		cfg.ClientSecret = s.cfg.ClientSecret
	}
	if err := cfg.Normalise(); err != nil {
		return Config{}, err
	}
	cfg.UpdatedAt = time.Now().UTC()
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return Config{}, err
	}
	if err := os.WriteFile(s.path+".tmp", raw, 0o600); err != nil {
		return Config{}, err
	}
	if err := os.Rename(s.path+".tmp", s.path); err != nil {
		return Config{}, err
	}
	s.cfg = cfg
	s.stamp = s.fileStamp()
	return cfg, nil
}
