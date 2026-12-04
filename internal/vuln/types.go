// Package vuln runs Trivy and Grype over package inventories and decides,
// by policy, which packages may be pulled through, kept or served.
package vuln

import (
	"sort"
	"strings"
)

// Severity orders vulnerability severities.
type Severity int

// Severities, lowest to highest.
const (
	SevUnknown Severity = iota
	SevNegligible
	SevLow
	SevMedium
	SevHigh
	SevCritical
)

// ParseSeverity understands both scanners' spellings.
func ParseSeverity(s string) Severity {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return SevCritical
	case "high":
		return SevHigh
	case "medium", "moderate":
		return SevMedium
	case "low":
		return SevLow
	case "negligible":
		return SevNegligible
	}
	return SevUnknown
}

func (s Severity) String() string {
	switch s {
	case SevCritical:
		return "critical"
	case SevHigh:
		return "high"
	case SevMedium:
		return "medium"
	case SevLow:
		return "low"
	case SevNegligible:
		return "negligible"
	}
	return "unknown"
}

// Ecosystems.
const (
	EcoDeb  = "deb"
	EcoPyPI = "pypi"
)

// Distro identifies the operating system release whose advisories apply
// to a set of deb packages.
type Distro struct {
	ID       string `json:"id"`                 // ubuntu, debian
	Version  string `json:"version"`            // 24.04, 12
	Codename string `json:"codename,omitempty"` // noble, bookworm
}

func (d *Distro) String() string {
	if d == nil {
		return ""
	}
	return d.ID + " " + d.Version
}

// Package is one package version to assess. Key is the caller's handle
// for it (a file path, a version) and comes back in the results.
type Package struct {
	Key        string
	Name       string
	Version    string
	Arch       string
	SrcName    string // deb source package, when it differs from Name
	SrcVersion string
}

// Finding is one vulnerability affecting a package, merged across scanners.
type Finding struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases,omitempty"`
	Severity string   `json:"severity"`
	// FixedVersion is the first version carrying the fix, when one is stated.
	FixedVersion string `json:"fixedVersion,omitempty"`
	// FixState is fixed, not-fixed, wont-fix or unknown.
	FixState string   `json:"fixState,omitempty"`
	Scanners []string `json:"scanners"`
	// Component names the bundled library a content finding is about
	// ("golang.org/x/net 0.17.0" inside a vendor package).
	Component string `json:"component,omitempty"`
}

// Sev returns the parsed severity.
func (f Finding) Sev() Severity { return ParseSeverity(f.Severity) }

// rawFinding is one scanner's report before merging.
type rawFinding struct {
	Key      string
	ID       string
	Related  []string
	Severity Severity
	Fixed    []string
	FixState string
	Scanner  string
}

func canonicalID(id string, related []string) string {
	if strings.HasPrefix(id, "CVE-") {
		return id
	}
	for _, r := range related {
		if strings.HasPrefix(r, "CVE-") {
			return r
		}
	}
	return id
}

// merge folds per-scanner findings into one list per package key. cmp
// orders versions of the ecosystem (nil falls back to string order);
// installed maps a key to its installed version.
func merge(raw []rawFinding, installed map[string]string, cmp func(a, b string) int) map[string][]Finding {
	if cmp == nil {
		cmp = strings.Compare
	}
	type slot struct {
		f       Finding
		sev     Severity
		aliases map[string]bool
		scan    map[string]bool
	}
	byKey := map[string]map[string]*slot{}
	for _, r := range raw {
		id := canonicalID(r.ID, r.Related)
		m := byKey[r.Key]
		if m == nil {
			m = map[string]*slot{}
			byKey[r.Key] = m
		}
		s := m[id]
		if s == nil {
			s = &slot{f: Finding{ID: id}, aliases: map[string]bool{}, scan: map[string]bool{}}
			m[id] = s
		}
		for _, a := range append([]string{r.ID}, r.Related...) {
			if a != "" && a != id {
				s.aliases[a] = true
			}
		}
		s.scan[r.Scanner] = true
		if r.Severity > s.sev {
			s.sev = r.Severity
		}
		// The applicable fix is the lowest stated version above the
		// installed one; when scanners disagree keep the higher, so the
		// version we point to satisfies both.
		best := ""
		for _, v := range r.Fixed {
			v = strings.TrimSpace(v)
			if v == "" || cmp(v, installed[r.Key]) <= 0 {
				continue
			}
			if best == "" || cmp(v, best) < 0 {
				best = v
			}
		}
		if best != "" && (s.f.FixedVersion == "" || cmp(best, s.f.FixedVersion) > 0) {
			s.f.FixedVersion = best
		}
		if st := normaliseFixState(r.FixState, best); fixRank(st) > fixRank(s.f.FixState) {
			s.f.FixState = st
		}
	}
	out := make(map[string][]Finding, len(byKey))
	for key, m := range byKey {
		list := make([]Finding, 0, len(m))
		for _, s := range m {
			s.f.Severity = s.sev.String()
			switch {
			case s.f.FixedVersion != "":
				s.f.FixState = "fixed"
			case s.f.FixState == "":
				s.f.FixState = "unknown"
			}
			for a := range s.aliases {
				s.f.Aliases = append(s.f.Aliases, a)
			}
			sort.Strings(s.f.Aliases)
			for sc := range s.scan {
				s.f.Scanners = append(s.f.Scanners, sc)
			}
			sort.Strings(s.f.Scanners)
			list = append(list, s.f)
		}
		sort.Slice(list, func(i, j int) bool {
			if a, b := list[i].Sev(), list[j].Sev(); a != b {
				return a > b
			}
			return list[i].ID < list[j].ID
		})
		out[key] = list
	}
	return out
}

func normaliseFixState(state, fixed string) string {
	if fixed != "" {
		return "fixed"
	}
	switch strings.ToLower(strings.ReplaceAll(state, "_", "-")) {
	case "fixed":
		// A fix exists, but not above the installed version: nothing to point to.
		return "unknown"
	case "not-fixed", "affected", "fix-deferred", "under-investigation":
		return "not-fixed"
	case "wont-fix", "will-not-fix", "end-of-life":
		return "wont-fix"
	}
	return "unknown"
}

func fixRank(state string) int {
	switch state {
	case "fixed":
		return 3
	case "wont-fix":
		return 2
	case "not-fixed":
		return 1
	}
	return 0
}
