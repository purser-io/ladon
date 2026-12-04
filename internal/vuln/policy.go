package vuln

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Modes.
const (
	ModeEnforce = "enforce" // block and purge
	ModeReport  = "report"  // record what would be blocked, serve anyway
)

// Policy is the vulnerability gate's configuration.
type Policy struct {
	Enabled bool   `json:"enabled"`
	Mode    string `json:"mode"`
	// Severities that block a package (critical, high, medium).
	Severities []string `json:"severities"`
	// Scanners to run; a package is blocked when any of them reports a
	// blocking finding.
	Scanners []string `json:"scanners"`
	// IgnoreUnfixed lets through findings for which no fixed version is
	// stated. Off by default: critical and high block regardless.
	IgnoreUnfixed bool `json:"ignoreUnfixed"`
	// FailOpen serves packages when a scan cannot run (scanner missing,
	// no database). Off by default: no verdict means no package.
	FailOpen bool `json:"failOpen"`
	// AllowIDs are vulnerability ids accepted as risk (never block).
	AllowIDs []string `json:"allowIds"`
	// AllowPackages are packages exempt from blocking: "name" or
	// "ecosystem:name" (deb:openssl, pypi:requests).
	AllowPackages []string `json:"allowPackages"`
	// ExemptRemotes are remotes the gate ignores.
	ExemptRemotes []string `json:"exemptRemotes"`
	// EnsureFixes makes the fixed version of a blocked package available
	// (located and, for pull-through caches, fetched).
	EnsureFixes bool `json:"ensureFixes"`
	// ContentScan unpacks packages of repositories that have no
	// distribution advisories (vendor repositories, uploads) and scans
	// what is inside. MaxContentBytes, when set, caps the package size:
	// larger packages cannot be inspected and are refused (0: no cap).
	ContentScan     bool  `json:"contentScan"`
	MaxContentBytes int64 `json:"maxContentBytes"`
	// DBUpdateHours is how often databases are refreshed and everything
	// held is re-checked (0: default 12).
	DBUpdateHours int       `json:"dbUpdateHours"`
	UpdatedAt     time.Time `json:"updatedAt,omitzero"`
	UpdatedBy     string    `json:"updatedBy,omitempty"`
}

// DefaultPolicy is the gate as shipped: on and strict. Nothing with a
// critical or high finding is pulled through or kept unless an admin
// relaxes it.
func DefaultPolicy() Policy {
	return Policy{
		Enabled: true, Mode: ModeEnforce, Severities: []string{"critical", "high"}, Scanners: []string{"trivy", "grype"},
		EnsureFixes: true, ContentScan: true, DBUpdateHours: 12,
	}
}

// MaxUnpackBytes bounds what one package may unpack to when the policy
// sets no cap of its own.
const MaxUnpackBytes = 96 << 30

func cleanList(in []string, lower bool) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, v := range in {
		v = strings.TrimSpace(v)
		if lower {
			v = strings.ToLower(v)
		}
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// Validate normalises the policy.
func (p *Policy) Validate() error {
	if p.Mode == "" {
		p.Mode = ModeEnforce
	}
	if p.Mode != ModeEnforce && p.Mode != ModeReport {
		return fmt.Errorf("mode must be %s or %s", ModeEnforce, ModeReport)
	}
	p.Severities = cleanList(p.Severities, true)
	for _, s := range p.Severities {
		if sev := ParseSeverity(s); sev < SevMedium {
			return fmt.Errorf("severity %q cannot be gated; use critical, high or medium", s)
		}
	}
	if len(p.Severities) == 0 {
		return fmt.Errorf("pick at least one severity")
	}
	p.Scanners = cleanList(p.Scanners, true)
	for _, s := range p.Scanners {
		if s != "trivy" && s != "grype" {
			return fmt.Errorf("unknown scanner %q", s)
		}
	}
	if len(p.Scanners) == 0 {
		return fmt.Errorf("enable at least one scanner")
	}
	p.AllowIDs = cleanList(p.AllowIDs, false)
	for i, id := range p.AllowIDs {
		p.AllowIDs[i] = strings.ToUpper(id)
	}
	p.AllowPackages = cleanList(p.AllowPackages, true)
	p.ExemptRemotes = cleanList(p.ExemptRemotes, false)
	if p.DBUpdateHours < 0 || p.DBUpdateHours > 24*30 {
		return fmt.Errorf("dbUpdateHours must be between 1 and 720")
	}
	if p.DBUpdateHours == 0 {
		p.DBUpdateHours = 12
	}
	if p.MaxContentBytes < 0 {
		return fmt.Errorf("maxContentBytes must not be negative")
	}
	return nil
}

// Active reports whether the gate applies to a remote.
func (p Policy) Active(remoteName string) bool {
	if !p.Enabled {
		return false
	}
	for _, r := range p.ExemptRemotes {
		if r == remoteName {
			return false
		}
	}
	return true
}

// Enforcing reports whether blocked packages are refused (not just reported).
func (p Policy) Enforcing() bool { return p.Enabled && p.Mode != ModeReport }

func (p Policy) blocksSeverity(s Severity) bool {
	for _, v := range p.Severities {
		if ParseSeverity(v) == s {
			return true
		}
	}
	return false
}

// Blocking returns the findings that block a package under the policy;
// an empty result means the package may pass.
func (p Policy) Blocking(ecosystem, name string, findings []Finding) []Finding {
	if len(findings) == 0 {
		return nil
	}
	name = strings.ToLower(name)
	for _, a := range p.AllowPackages {
		if a == name || a == ecosystem+":"+name {
			return nil
		}
	}
	allowed := func(f Finding) bool {
		for _, id := range p.AllowIDs {
			if strings.EqualFold(id, f.ID) {
				return true
			}
			for _, al := range f.Aliases {
				if strings.EqualFold(id, al) {
					return true
				}
			}
		}
		return false
	}
	var out []Finding
	for _, f := range findings {
		if !p.blocksSeverity(f.Sev()) || allowed(f) {
			continue
		}
		if p.IgnoreUnfixed && f.FixedVersion == "" {
			continue
		}
		out = append(out, f)
	}
	return out
}

// PolicyStore persists the policy as JSON.
type PolicyStore struct {
	path string
	mu   sync.RWMutex
	cur  Policy
	mod  time.Time
}

// NewPolicyStore loads <dir>/policy.json, or the defaults.
func NewPolicyStore(dir string) (*PolicyStore, error) {
	return NewPolicyStoreWith(dir, DefaultPolicy())
}

// NewPolicyStoreWith is NewPolicyStore with the policy to start from
// when none has been saved yet.
func NewPolicyStoreWith(dir string, initial Policy) (*PolicyStore, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	s := &PolicyStore{path: filepath.Join(dir, "policy.json"), cur: initial}
	if err := s.reload(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *PolicyStore) reload() error {
	st, err := os.Stat(s.path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		return err
	}
	p := DefaultPolicy()
	if err := json.Unmarshal(data, &p); err != nil {
		return fmt.Errorf("parse %s: %w", s.path, err)
	}
	if err := p.Validate(); err != nil {
		return fmt.Errorf("%s: %w", s.path, err)
	}
	s.cur, s.mod = p, st.ModTime()
	return nil
}

// Get returns the current policy (re-read when another replica changed it).
func (s *PolicyStore) Get() Policy {
	s.mu.RLock()
	p, mod := s.cur, s.mod
	s.mu.RUnlock()
	if st, err := os.Stat(s.path); err == nil && !st.ModTime().Equal(mod) {
		s.mu.Lock()
		if err := s.reload(); err == nil {
			p = s.cur
		}
		s.mu.Unlock()
	}
	return p
}

// Put validates and saves a policy.
func (s *PolicyStore) Put(p Policy, by string) (Policy, error) {
	if err := p.Validate(); err != nil {
		return p, err
	}
	p.UpdatedAt, p.UpdatedBy = time.Now().UTC(), by
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return p, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.WriteFile(s.path+".tmp", data, 0o600); err != nil {
		return p, err
	}
	if err := os.Rename(s.path+".tmp", s.path); err != nil {
		return p, err
	}
	s.cur = p
	if st, err := os.Stat(s.path); err == nil {
		s.mod = st.ModTime()
	}
	return p, nil
}
