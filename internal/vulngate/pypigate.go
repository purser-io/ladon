package vulngate

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"ladon/internal/pypi"
	"ladon/internal/remote"
	"ladon/internal/vuln"
)

// pypiState is the review of one project. Advisories for PyPI packages
// do not depend on which remote served them, so it is shared.
type pypiState struct {
	mu        sync.Mutex
	path      string
	Project   string                  `json:"project"`
	Stamp     string                  `json:"stamp"`
	PolicyKey string                  `json:"policyKey"`
	Checked   map[string]bool         `json:"checked"`
	Versions  map[string]*PkgFindings `json:"versions"` // only versions with findings
	// All is the last full version list seen, for picking fixes.
	All       []string  `json:"all,omitempty"`
	ScannedAt time.Time `json:"scannedAt"`
}

func (g *Gate) pypiProject(project string) *pypiState {
	project = pypi.Normalize(project)
	g.mu.Lock()
	defer g.mu.Unlock()
	if ps, ok := g.pypiSt[project]; ok {
		return ps
	}
	ps := &pypiState{Project: project, path: filepath.Join(g.dir, "pypi", project+".json")}
	if data, err := os.ReadFile(ps.path); err == nil {
		_ = json.Unmarshal(data, ps)
	}
	if ps.Checked == nil {
		ps.Checked = map[string]bool{}
	}
	if ps.Versions == nil {
		ps.Versions = map[string]*PkgFindings{}
	}
	g.pypiSt[project] = ps
	return ps
}

func (ps *pypiState) save() {
	if data, err := json.Marshal(ps); err == nil {
		_ = writeFileAtomic(ps.path, data)
	}
}

// pypiFix picks the version to move to: the newest allowed version at or
// above the stated fix (or simply above the blocked one when no fix is
// stated).
func pypiFix(pol vuln.Policy, ps *pypiState, version string, blocking []vuln.Finding) *FixInfo {
	fix := &FixInfo{CheckedAt: time.Now().UTC()}
	for _, f := range blocking {
		if f.FixedVersion != "" && (fix.Version == "" || pypi.CompareVersions(f.FixedVersion, fix.Version) > 0) {
			fix.Version = f.FixedVersion
		}
	}
	for i := len(ps.All) - 1; i >= 0; i-- { // newest first
		v := ps.All[i]
		if fix.Version != "" && pypi.CompareVersions(v, fix.Version) < 0 {
			break
		}
		if fix.Version == "" && pypi.CompareVersions(v, version) <= 0 {
			break
		}
		if !ps.Checked[v] {
			continue
		}
		if pf := ps.Versions[v]; pf != nil && len(pol.Blocking(vuln.EcoPyPI, ps.Project, pf.Findings)) > 0 {
			continue
		}
		// Prefer a final release over a pre-release when both qualify.
		if fix.Offered == "" || (isPre(fix.Offered) && !isPre(v)) {
			fix.Available, fix.Offered = true, v
			if !isPre(v) {
				break
			}
		}
	}
	switch {
	case fix.Available:
	case fix.Version == "":
		fix.Note = "no fixed version is published"
	case len(ps.All) == 0:
		fix.Note = "open the project index through this server to locate it"
	default:
		fix.Note = "not offered by the upstream index"
	}
	return fix
}

func isPre(v string) bool {
	v = strings.ToLower(v)
	for _, tag := range []string{"a", "b", "rc", "dev", "pre"} {
		if i := strings.Index(v, tag); i > 0 && v[i-1] >= '0' && v[i-1] <= '9' {
			return true
		}
	}
	return false
}

// Review implements pypi.Gate.
func (g *Gate) Review(ctx context.Context, cfg remote.Config, project string, versions []string) (map[string]string, error) {
	pol := g.policy()
	ps := g.pypiProject(project)
	ps.mu.Lock()
	defer ps.mu.Unlock()
	blocked := map[string]string{}
	stamp, pk := g.engine.Stamp(ctx), policyKey(pol)
	if ps.Stamp != stamp || ps.PolicyKey != pk {
		ps.Stamp, ps.PolicyKey = stamp, pk
		ps.Checked, ps.Versions = map[string]bool{}, map[string]*PkgFindings{}
	}
	if len(versions) > 1 {
		ps.All = append([]string{}, versions...)
	}
	req := vuln.Request{Ecosystem: vuln.EcoPyPI, Compare: pypi.CompareVersions, MinSeverity: lowestGated(pol)}
	for _, v := range versions {
		if v == "" {
			// No version can be read from the file name, so no verdict.
			if pol.Enforcing() {
				blocked[v] = "vulnerability gate: the version of this file cannot be determined"
			}
			continue
		}
		if !ps.Checked[v] {
			req.Packages = append(req.Packages, vuln.Package{Key: v, Name: ps.Project, Version: v})
		}
	}
	if len(req.Packages) > 0 {
		res, err := g.engine.Scan(ctx, req)
		if err != nil {
			logf("pypi %s: %v", ps.Project, err)
			if pol.Enforcing() && !pol.FailOpen {
				return nil, &pypi.BlockedError{Reason: "vulnerability gate: " + err.Error(), Pending: true}
			}
			return nil, nil
		}
		ps.Stamp = res.Stamp
		for _, p := range req.Packages {
			ps.Checked[p.Version] = true
			if kept, total := trim(pol, res.Findings[p.Key]); len(kept) > 0 {
				ps.Versions[p.Version] = &PkgFindings{Name: ps.Project, Version: p.Version, Findings: kept, Total: total}
			}
		}
		ps.ScannedAt = time.Now().UTC()
		defer ps.save()
	}
	for _, v := range versions {
		pf := ps.Versions[v]
		if pf == nil {
			continue
		}
		b := pol.Blocking(vuln.EcoPyPI, ps.Project, pf.Findings)
		if len(b) == 0 {
			pf.Fix = nil
			continue
		}
		pf.Fix = pypiFix(pol, ps, v, b)
		if pol.Enforcing() {
			blocked[v] = reason(ps.Project, v, b, pf.Fix)
		}
	}
	return blocked, nil
}

// Refused implements pypi.Gate: a client asked for a refused file. The
// matching file of the fixed version is fetched so the upgrade works
// even if the upstream is unreachable later.
func (g *Gate) Refused(cfg remote.Config, project, filename, why string) {
	pol := g.policy()
	version := pypi.VersionOf(filename)
	ps := g.pypiProject(project)
	ps.mu.Lock()
	var fix *FixInfo
	if pf := ps.Versions[version]; pf != nil && pf.Fix != nil {
		c := *pf.Fix
		fix = &c
	}
	ps.mu.Unlock()
	ev := Event{Action: "refused", Remote: cfg.Name, Type: "pypi", Package: pypi.Normalize(project), Version: version, Path: filename, Reason: why}
	if fix != nil {
		ev.Fix = fix.Offered
	}
	g.emit(ev)
	if fix == nil || !fix.Available || !pol.EnsureFixes || cfg.Offline {
		return
	}
	go g.fetchPyPIFix(cfg, project, filename, version, fix.Offered)
}

// fetchPyPIFix caches the file of the fixed version that corresponds to
// the refused one: same wheel tags when it exists, the sdist otherwise.
func (g *Gate) fetchPyPIFix(cfg remote.Config, project, filename, version, fixed string) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	idx, err := g.pypi.Project(ctx, cfg, project, false)
	if err != nil {
		return
	}
	same := strings.Replace(filename, "-"+version, "-"+fixed, 1)
	pick := ""
	for _, l := range idx.Links {
		if pypi.VersionOf(l.Filename) != fixed || l.Yanked != "" {
			continue
		}
		switch {
		case l.Filename == same:
			pick = l.Filename
		case pick == "" && strings.HasSuffix(l.Filename, "-none-any.whl"):
			pick = l.Filename
		case pick == "" && !strings.HasSuffix(l.Filename, ".whl"):
			pick = l.Filename
		}
		if pick == same {
			break
		}
	}
	if pick == "" {
		return
	}
	if cached := g.pypi.CachedFiles(cfg.Name, project); len(cached) > 0 {
		for _, m := range cached {
			if m.Filename == pick {
				return
			}
		}
	}
	if _, err := g.pypi.Fetch(ctx, cfg, project, pick); err != nil {
		logf("pypi %s: fetching fix %s: %v", project, pick, err)
		return
	}
	g.emit(Event{Action: "fix-fetched", Remote: cfg.Name, Type: "pypi", Package: pypi.Normalize(project), Version: fixed, Path: pick, Reason: "fixes blocked " + version})
}

// rescanPyPI re-reviews every project a remote holds files of and purges
// the files of versions that are now refused.
func (g *Gate) rescanPyPI(ctx context.Context, cfg remote.Config) (int, error) {
	pol := g.policy()
	if !pol.Active(cfg.Name) {
		return 0, nil
	}
	purged := 0
	for _, project := range g.pypi.CachedProjects(cfg.Name) {
		if ctx.Err() != nil {
			return purged, ctx.Err()
		}
		files := g.pypi.CachedFiles(cfg.Name, project)
		var versions []string
		if idx, ok := g.pypi.CachedIndex(cfg, project); ok {
			versions = pypi.Versions(idx)
		}
		seen := map[string]bool{}
		for _, v := range versions {
			seen[v] = true
		}
		for _, f := range files {
			if v := pypi.VersionOf(f.Filename); !seen[v] {
				seen[v] = true
				versions = append(versions, v)
			}
		}
		if len(versions) == 0 {
			continue
		}
		blocked, err := g.Review(ctx, cfg, project, versions)
		if err != nil {
			return purged, err
		}
		for _, f := range files {
			v := pypi.VersionOf(f.Filename)
			why, bad := blocked[v]
			if !bad {
				continue
			}
			if g.pypi.RemoveFile(cfg, project, f.Filename) {
				purged++
				g.emit(Event{Action: "purged", Remote: cfg.Name, Type: "pypi", Package: project, Version: v, Path: f.Filename, Reason: why})
				g.Refused(cfg, project, f.Filename, why)
			}
		}
	}
	return purged, nil
}
