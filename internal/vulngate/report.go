package vulngate

import (
	"context"
	"sort"
	"strings"
	"time"

	"ladon/internal/pypi"
	"ladon/internal/remote"
	"ladon/internal/vuln"
)

// RemoteSummary is the gate's view of one remote.
type RemoteSummary struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Mirror  bool   `json:"mirror,omitempty"`
	Offline bool   `json:"offline,omitempty"`
	// Gated is false for exempt and offline remotes.
	Gated bool `json:"gated"`
	// Reviewed is true once every inventory of the remote has a verdict.
	Reviewed bool `json:"reviewed"`
	// Coverage is advisories (distribution advisories apply), content
	// (packages are unpacked and inspected) or none.
	Coverage     string    `json:"coverage"`
	Inventories  int       `json:"inventories"`
	Packages     int       `json:"packages"`
	Blocked      int       `json:"blocked"`
	FixAvailable int       `json:"fixAvailable"`
	FixMissing   int       `json:"fixMissing"`
	Unfixed      int       `json:"unfixed"`
	Unscanned    int       `json:"unscanned"`
	Purged       int       `json:"purged"`
	LastReview   time.Time `json:"lastReview,omitzero"`
	Note         string    `json:"note,omitempty"`
}

// BlockedPackage is one refused package with its findings and fix.
type BlockedPackage struct {
	Remote   string         `json:"remote"`
	Type     string         `json:"type"`
	Name     string         `json:"name"`
	Version  string         `json:"version"`
	Arch     string         `json:"arch,omitempty"`
	Distro   string         `json:"distro,omitempty"`
	Path     string         `json:"path,omitempty"`
	Findings []vuln.Finding `json:"findings"`
	Total    int            `json:"total"`
	Fix      *FixInfo       `json:"fix,omitempty"`
}

func tally(s *RemoteSummary, fix *FixInfo, blocking []vuln.Finding) {
	s.Blocked++
	stated := false
	for _, f := range blocking {
		if f.FixedVersion != "" {
			stated = true
		}
	}
	unfixed := false
	for _, f := range blocking {
		if f.FixedVersion == "" {
			unfixed = true
		}
	}
	switch {
	case fix != nil && fix.Available:
		s.FixAvailable++
	case stated && !unfixed:
		// Every blocking finding states a fix, and it is not offered here.
		s.FixMissing++
	default:
		s.Unfixed++
	}
}

// Summary reports every APT and PyPI remote.
func (g *Gate) Summary(ctx context.Context) []RemoteSummary {
	pol := g.policy()
	out := []RemoteSummary{}
	for _, cfg := range g.remotes.List() {
		kind := cfg.Kind()
		if kind != remote.TypeAPT && kind != remote.TypePyPI {
			continue
		}
		s := RemoteSummary{Name: cfg.Name, Type: kind, Mirror: cfg.Mirror != nil, Offline: cfg.Offline, Gated: pol.Active(cfg.Name) && cfg.Enabled, Coverage: "advisories"}
		switch {
		case !pol.Enabled:
			s.Note = "the gate is off"
		case !s.Gated:
			s.Note = "exempt"
		}
		if kind == remote.TypePyPI {
			s.Reviewed = true
			for _, bp := range g.blockedPyPI(pol, cfg, &s) {
				_ = bp
			}
			out = append(out, s)
			continue
		}
		st := g.aptState(cfg.Name)
		st.mu.Lock()
		advisories, content := 0, 0
		for _, rec := range st.Sources {
			s.Inventories++
			s.Packages += rec.Packages
			if rec.Content {
				content++
			} else {
				advisories++
			}
			if rec.ScannedAt.After(s.LastReview) {
				s.LastReview = rec.ScannedAt
			}
		}
		switch {
		case advisories == 0 && content > 0:
			s.Coverage = "content"
			if !pol.ContentScan {
				s.Coverage = "none"
				s.Note = "no advisories exist for this repository and content scanning is off"
			}
		case advisories == 0:
			s.Coverage = "pending"
		}
		for _, pf := range st.byRel {
			if b := pol.Blocking(vuln.EcoDeb, pf.Name, pf.Findings); len(b) > 0 {
				tally(&s, pf.Fix, b)
			}
		}
		for _, rec := range st.Content {
			if rec.Skipped != "" {
				s.Unscanned++
			}
			if rec.CheckedAt.After(s.LastReview) {
				s.LastReview = rec.CheckedAt
			}
			if b := pol.Blocking(vuln.EcoDeb, rec.Name, rec.Findings); len(b) > 0 {
				tally(&s, rec.Fix, b)
			}
		}
		s.Purged = st.Purged
		s.Reviewed = len(st.Sources) > 0
		if cfg.Mirror != nil {
			for _, suite := range cfg.Mirror.Suites {
				if _, ok := st.Sources[mirrorDir(cfg, suite)]; !ok {
					s.Reviewed = false
				}
			}
		}
		st.mu.Unlock()
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (g *Gate) blockedPyPI(pol vuln.Policy, cfg remote.Config, s *RemoteSummary) []BlockedPackage {
	var out []BlockedPackage
	for _, project := range g.pypi.CachedProjects(cfg.Name) {
		ps := g.pypiProject(project)
		ps.mu.Lock()
		if s != nil {
			s.Inventories++
			s.Packages += len(ps.Checked)
			if ps.ScannedAt.After(s.LastReview) {
				s.LastReview = ps.ScannedAt
			}
		}
		for v, pf := range ps.Versions {
			b := pol.Blocking(vuln.EcoPyPI, ps.Project, pf.Findings)
			if len(b) == 0 {
				continue
			}
			fix := pf.Fix
			if fix == nil {
				fix = pypiFix(pol, ps, v, b)
			}
			if s != nil {
				tally(s, fix, b)
			}
			out = append(out, BlockedPackage{Remote: cfg.Name, Type: remote.TypePyPI, Name: ps.Project, Version: v, Findings: pf.Findings, Total: pf.Total, Fix: fix})
		}
		ps.mu.Unlock()
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return pypi.CompareVersions(out[i].Version, out[j].Version) > 0
	})
	return out
}

// Blocked lists the refused packages of a remote, most severe first.
// query keeps packages whose name contains it, or, starting with "!",
// drops those ("!linux" hides the kernels). total is the count after
// filtering; the list is cut to limit (0: no limit).
func (g *Gate) Blocked(ctx context.Context, remoteName, query string, limit int) (list []BlockedPackage, total int) {
	pol := g.policy()
	cfg, err := g.remotes.Get(remoteName)
	if err != nil {
		return nil, 0
	}
	if cfg.Kind() == remote.TypePyPI {
		list = g.blockedPyPI(pol, cfg, nil)
	} else {
		st := g.aptState(remoteName)
		st.mu.Lock()
		for rel, pf := range st.byRel {
			if b := pol.Blocking(vuln.EcoDeb, pf.Name, pf.Findings); len(b) > 0 {
				list = append(list, BlockedPackage{Remote: remoteName, Type: remote.TypeAPT, Name: pf.Name, Version: pf.Version, Arch: pf.Arch, Distro: pf.Distro, Path: rel, Findings: b, Total: pf.Total, Fix: pf.Fix})
			}
		}
		for _, rec := range st.Content {
			if b := pol.Blocking(vuln.EcoDeb, rec.Name, rec.Findings); len(b) > 0 {
				list = append(list, BlockedPackage{Remote: remoteName, Type: remote.TypeAPT, Name: rec.Name, Version: rec.Version, Path: rec.Rel, Findings: b, Total: rec.Total, Fix: rec.Fix})
			}
		}
		st.mu.Unlock()
		sort.Slice(list, func(i, j int) bool {
			a, b := list[i], list[j]
			if x, y := a.Findings[0].Sev(), b.Findings[0].Sev(); x != y {
				return x > y
			}
			if a.Name != b.Name {
				return a.Name < b.Name
			}
			return a.Path < b.Path
		})
	}
	if query = strings.ToLower(strings.TrimSpace(query)); query != "" {
		drop := strings.HasPrefix(query, "!")
		query = strings.TrimPrefix(query, "!")
		kept := list[:0]
		for _, b := range list {
			if strings.Contains(strings.ToLower(b.Name), query) != drop {
				kept = append(kept, b)
			}
		}
		list = kept
	}
	total = len(list)
	if limit > 0 && len(list) > limit {
		list = list[:limit]
	}
	return list, total
}
