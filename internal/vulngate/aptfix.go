package vulngate

import (
	"context"
	"path"
	"sort"
	"strings"
	"time"

	"ladon/internal/apt"
	"ladon/internal/remote"
	"ladon/internal/vuln"
)

// queueFixes schedules fix resolution for a remote shortly, coalescing
// bursts (a sync reviews many suites in a row).
func (g *Gate) queueFixes(name string) {
	g.fixMu.Lock()
	if g.fixPending[name] {
		g.fixMu.Unlock()
		return
	}
	g.fixPending[name] = true
	g.fixMu.Unlock()
	go func() {
		time.Sleep(3 * time.Second)
		g.fixMu.Lock()
		delete(g.fixPending, name)
		g.fixMu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		g.ResolveAptFixes(ctx, name)
	}()
}

type fixNeed struct {
	distro, name, arch string
	// version is the fix to reach; empty when no finding states one, in
	// which case any newer allowed version will do.
	version string
	current string // the refused version this need is about
	// unfixed is set when a blocking finding states no fix at all: the
	// stated fix version, if any, does not clear the package.
	unfixed bool
	// ckey groups candidates: every version of the package shares it.
	ckey string
	rels []string
}

type fixCandidate struct {
	remote, rel, version string
	// srcVersion is the candidate's source package version: fixed
	// versions are stated in those, and a binary can be numbered
	// differently from its source.
	srcVersion string
	mirrored   bool // part of a mirror's snapshot (vs only located upstream)
	suite      string
}

// inventory replays every reviewed package list of a remote.
func (g *Gate) inventory(ctx context.Context, cfg remote.Config, fn func(distro *vuln.Distro, suite string, mirrored bool, pkgs []apt.IndexedPackage)) {
	st := g.aptStateFor(cfg)
	if cfg.Mirror != nil {
		_ = g.apt.MirrorInventory(ctx, cfg, func(suite apt.SuiteInfo, pkgs []apt.IndexedPackage) error {
			if d := distroOf(suite.Fields); d != nil {
				fn(d, suite.Key, true, pkgs)
			}
			return nil
		})
	}
	st.mu.Lock()
	type src struct {
		key string
		rec sourceRec
	}
	var list []src
	for key, rec := range st.Sources {
		if rec.Distro != nil && rec.Index != "" {
			list = append(list, src{key, *rec})
		}
	}
	st.mu.Unlock()
	for _, s := range list {
		if ctx.Err() != nil {
			return
		}
		if !g.apt.HasBlob(ctx, s.rec.Digest) {
			continue
		}
		raw, err := g.apt.ReadBlob(ctx, s.rec.Digest)
		if err != nil {
			continue
		}
		pkgs, err := apt.ParseIndex(s.rec.Index, raw, apt.PoolBase(s.rec.Dir))
		if err != nil {
			continue
		}
		fn(s.rec.Distro, s.rec.Dir, cfg.Mirror == nil, pkgs)
	}
}

func (g *Gate) blockedIn(pol vuln.Policy, remoteName, rel string) bool {
	st := g.aptState(remoteName)
	st.mu.Lock()
	pf := st.byRel[rel]
	st.mu.Unlock()
	return pf != nil && len(pol.Blocking(vuln.EcoDeb, pf.Name, pf.Findings)) > 0
}

// ResolveAptFixes works out, for every blocked package of a remote,
// whether the fixed version is available here, looks for it upstream in
// the release's update pockets when it is not, and fetches fixes for
// blocked files that were asked for.
func (g *Gate) ResolveAptFixes(ctx context.Context, name string) {
	pol := g.policy()
	cfg, err := g.remotes.Get(name)
	if err != nil || !pol.Active(name) {
		return
	}
	st := g.aptState(name)
	st.fixRun.Lock()
	defer st.fixRun.Unlock()
	needs := map[string]*fixNeed{}
	wantNames := map[string]bool{}
	st.mu.Lock()
	for rel, pf := range st.byRel {
		blocking := pol.Blocking(vuln.EcoDeb, pf.Name, pf.Findings)
		if len(blocking) == 0 {
			pf.Fix = nil
			continue
		}
		// One need per refused version: what fixes an old build says
		// nothing about a newer one refused for other findings.
		ckey := pf.Distro + "|" + pf.Name + "|" + pf.Arch
		key := ckey + "|" + pf.Version
		n := needs[key]
		if n == nil {
			n = &fixNeed{distro: pf.Distro, name: pf.Name, arch: pf.Arch, ckey: ckey}
			needs[key] = n
			wantNames[ckey] = true
		}
		n.rels = append(n.rels, rel)
		if n.current == "" || apt.CompareVersions(pf.Version, n.current) > 0 {
			n.current = pf.Version
		}
		for _, f := range blocking {
			if f.FixedVersion == "" {
				n.unfixed = true
			} else if n.version == "" || apt.CompareVersions(f.FixedVersion, n.version) > 0 {
				n.version = f.FixedVersion
			}
		}
	}
	st.mu.Unlock()
	// Read live: a refusal may arrive while the pockets are searched.
	wanted := func(rel string) bool {
		st.mu.Lock()
		defer st.mu.Unlock()
		_, ok := st.Wanted[rel]
		return ok
	}
	g.resolveContentFixes(pol, st)
	if len(needs) == 0 {
		st.mu.Lock()
		st.save()
		st.mu.Unlock()
		return
	}

	collect := func() map[string][]fixCandidate {
		cands := map[string][]fixCandidate{}
		for _, rc := range g.remotes.List() {
			if rc.Kind() != remote.TypeAPT || !rc.Enabled {
				continue
			}
			g.inventory(ctx, rc, func(d *vuln.Distro, suite string, mirrored bool, pkgs []apt.IndexedPackage) {
				for _, p := range pkgs {
					key := d.String() + "|" + p.Package + "|" + p.Arch
					if wantNames[key] {
						src := p.SourceVersion
						if src == "" {
							src = p.Version
						}
						cands[key] = append(cands[key], fixCandidate{remote: rc.Name, rel: p.Rel, version: p.Version, srcVersion: src, mirrored: mirrored, suite: suite})
					}
				}
			})
		}
		return cands
	}
	pick := func(n *fixNeed, list []fixCandidate) (best *fixCandidate, outside *fixCandidate) {
		for i := range list {
			c := &list[i]
			if n.version != "" && apt.CompareVersions(c.srcVersion, n.version) < 0 {
				continue
			}
			if apt.CompareVersions(c.version, n.current) <= 0 {
				continue
			}
			if g.blockedIn(pol, c.remote, c.rel) {
				continue
			}
			if !c.mirrored {
				if outside == nil || apt.CompareVersions(c.version, outside.version) > 0 {
					outside = c
				}
				continue
			}
			if best == nil || apt.CompareVersions(c.version, best.version) > 0 {
				best = c
			}
		}
		return best, outside
	}

	cands := collect()
	// Look upstream for fixes that no reviewed inventory offers: the
	// release's -updates and -security pockets on the same remote.
	if !cfg.Offline && pol.EnsureFixes {
		probe := map[string]map[string]bool{} // release dir -> component/arch pairs
		for _, n := range needs {
			if best, outside := pick(n, cands[n.ckey]); best != nil || outside != nil {
				continue
			}
			d := distroByString(st, n.distro)
			if d == nil || d.Codename == "" {
				continue
			}
			for _, rel := range n.rels {
				comp := componentOfRel(rel)
				if comp == "" {
					continue
				}
				for _, pocket := range []string{"-updates", "-security"} {
					dir := "dists/" + d.Codename + pocket + "/"
					if mirrorsDir(cfg, dir) {
						continue // already part of the mirror's own inventory
					}
					if probe[dir] == nil {
						probe[dir] = map[string]bool{}
					}
					probe[dir][comp+"|"+n.arch] = true
				}
			}
		}
		if len(probe) > 0 {
			for _, dir := range sortedKeys(probe) {
				if g.apt.ReadRelease(ctx, cfg, dir) == nil {
					if _, err := g.apt.FetchToCache(ctx, cfg, dir+"InRelease", ""); err != nil {
						if _, err := g.apt.FetchToCache(ctx, cfg, dir+"Release", ""); err != nil {
							continue // the upstream has no such pocket
						}
					}
				}
				for _, pair := range sortedKeys(probe[dir]) {
					comp, arch, _ := strings.Cut(pair, "|")
					// One index at a time, so package requests waiting
					// for their own index get a turn in between.
					st.scanMu.Lock()
					err := g.reviewDir(ctx, cfg, pol, st, dir, comp, arch)
					st.scanMu.Unlock()
					if err != nil {
						logf("%s: looking for fixes in %s: %v", name, dir, err)
					}
				}
			}
			cands = collect()
		}
	}

	now := time.Now().UTC()
	fetched := map[string]bool{}
	for _, key := range sortedKeys(needs) {
		n := needs[key]
		best, outside := pick(n, cands[n.ckey])
		fix := &FixInfo{Version: n.version, CheckedAt: now}
		switch {
		case best != nil:
			fix.Available, fix.Remote, fix.Path, fix.Offered = true, best.remote, best.rel, best.version
			rc, err := g.remotes.Get(best.remote)
			if err == nil {
				_, fix.Held = g.apt.CachedMeta(ctx, rc, best.rel)
				// A pull-through cache holds the fix before anyone has to
				// ask twice: fetch it when the blocked file was wanted.
				needIt := false
				for _, rel := range n.rels {
					if wanted(rel) {
						needIt = true
					}
				}
				if !fix.Held && needIt && rc.Mirror == nil && !rc.Offline && pol.EnsureFixes && !fetched[best.rel] {
					fetched[best.rel] = true
					if _, err := g.apt.FetchToCache(ctx, rc, best.rel, ""); err == nil {
						fix.Held = true
						g.emit(Event{Action: "fix-fetched", Remote: best.remote, Type: "apt", Package: n.name, Version: best.version, Path: best.rel, Reason: "fixes blocked " + n.current})
					} else {
						logf("%s: fetching fix %s: %v", best.remote, best.rel, err)
					}
				}
			}
		case outside != nil:
			fix.Remote, fix.Path, fix.Offered = outside.remote, outside.rel, outside.version
			pocket := strings.TrimSuffix(strings.TrimPrefix(outside.suite, "dists/"), "/")
			fix.Note = "published in " + pocket + ", which this mirror does not include; add that suite to the mirror"
		case n.version == "":
			fix.Note = "no fixed version is published"
		case n.unfixed:
			fix.Note = "also has findings with no fix: no published version passes"
		default:
			fix.Note = "not offered by any remote on this server"
		}
		asked := map[string]bool{}
		for _, rel := range n.rels {
			asked[rel] = wanted(rel)
		}
		st.mu.Lock()
		for _, rel := range n.rels {
			if pf := st.byRel[rel]; pf != nil {
				prev := pf.Fix
				pf.Fix = fix
				if !fix.Available && asked[rel] && (prev == nil || prev.Note != fix.Note) {
					go g.emit(Event{Action: "fix-missing", Remote: name, Type: "apt", Package: pf.Name, Version: pf.Version, Path: rel, Fix: fix.Version, Reason: fix.Note})
				}
			}
		}
		st.mu.Unlock()
	}
	st.mu.Lock()
	st.save()
	st.mu.Unlock()
}

func distroByString(st *aptState, s string) *vuln.Distro {
	st.mu.Lock()
	defer st.mu.Unlock()
	for _, rec := range st.Sources {
		if rec.Distro != nil && rec.Distro.String() == s {
			return rec.Distro
		}
	}
	return nil
}

// resolveContentFixes points blocked vendor packages at a newer build of
// the same package that passed its content review.
func (g *Gate) resolveContentFixes(pol vuln.Policy, st *aptState) {
	st.mu.Lock()
	defer st.mu.Unlock()
	byName := map[string][]*contentRec{}
	for _, rec := range st.Content {
		byName[rec.Name+"|"+archOfRel(rec.Rel)+"|"+path.Dir(rec.Rel)] = append(byName[rec.Name+"|"+archOfRel(rec.Rel)+"|"+path.Dir(rec.Rel)], rec)
	}
	now := time.Now().UTC()
	for _, list := range byName {
		sort.Slice(list, func(i, j int) bool { return apt.CompareVersions(list[i].Version, list[j].Version) > 0 })
		for _, rec := range list {
			if len(pol.Blocking(vuln.EcoDeb, rec.Name, rec.Findings)) == 0 {
				rec.Fix = nil
				continue
			}
			fix := &FixInfo{CheckedAt: now, Note: "no newer build of this package passed review"}
			for _, other := range list {
				if apt.CompareVersions(other.Version, rec.Version) <= 0 {
					break
				}
				if other.Skipped == "" && len(pol.Blocking(vuln.EcoDeb, other.Name, other.Findings)) == 0 {
					fix = &FixInfo{CheckedAt: now, Available: true, Remote: st.name, Path: other.Rel, Offered: other.Version, Held: true}
					break
				}
			}
			rec.Fix = fix
		}
	}
}

func mirrorsDir(cfg remote.Config, dir string) bool {
	if cfg.Mirror == nil {
		return false
	}
	for _, suite := range cfg.Mirror.Suites {
		if apt.MirrorSuiteDir(cfg.Mirror, suite) == dir {
			return true
		}
	}
	return false
}
