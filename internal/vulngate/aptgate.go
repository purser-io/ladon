package vulngate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"ladon/internal/apt"
	"ladon/internal/remote"
	"ladon/internal/vuln"
)

// sourceRec is the review of one inventory: a mirrored suite or one
// Packages index of a pull-through remote.
type sourceRec struct {
	Digest    string       `json:"digest"`
	Stamp     string       `json:"stamp"`
	PolicyKey string       `json:"policyKey"`
	Distro    *vuln.Distro `json:"distro,omitempty"`
	// Content marks suites without advisories: their packages are
	// reviewed by content instead.
	Content bool `json:"content,omitempty"`
	// Dir and Index locate a pull-through index (Release directory and
	// path under it) so its package list can be replayed from the blob.
	Dir       string                  `json:"dir,omitempty"`
	Index     string                  `json:"index,omitempty"`
	Packages  int                     `json:"packages"`
	ScannedAt time.Time               `json:"scannedAt"`
	Findings  map[string]*PkgFindings `json:"findings,omitempty"` // rel ->
}

// contentRec is the review of one package file by content.
type contentRec struct {
	Rel        string         `json:"rel"`
	Name       string         `json:"name"`
	Version    string         `json:"version"`
	Stamp      string         `json:"stamp"`
	PolicyKey  string         `json:"policyKey"`
	Components int            `json:"components"`
	Skipped    string         `json:"skipped,omitempty"`
	Findings   []vuln.Finding `json:"findings,omitempty"`
	Total      int            `json:"total"`
	Fix        *FixInfo       `json:"fix,omitempty"`
	CheckedAt  time.Time      `json:"checkedAt"`
}

type aptState struct {
	name string
	path string

	scanMu sync.Mutex // one discovery or scan per remote at a time
	fixRun sync.Mutex // one fix resolution per remote at a time

	mu      sync.Mutex
	Sources map[string]*sourceRec  `json:"sources"`
	Content map[string]*contentRec `json:"content"` // blob hash ->
	// Wanted are blocked files somebody asked for or that were purged:
	// their fixes are fetched ahead of the next request.
	Wanted map[string]time.Time `json:"wanted,omitempty"`
	Purged int                  `json:"purged"`
	// URL is the upstream the state was built from: a remote re-created
	// under the same name with another upstream starts over.
	URL string `json:"url,omitempty"`

	byRel       map[string]*PkgFindings
	known       map[uint64]struct{}
	loaded      map[string]bool
	lastRefresh time.Time
	savedAt     time.Time
}

func (g *Gate) aptState(name string) *aptState {
	g.mu.Lock()
	defer g.mu.Unlock()
	if st, ok := g.aptSt[name]; ok {
		return st
	}
	st := &aptState{name: name, path: filepath.Join(g.dir, "apt", name+".json"),
		Sources: map[string]*sourceRec{}, Content: map[string]*contentRec{}, Wanted: map[string]time.Time{},
		known: map[uint64]struct{}{}, loaded: map[string]bool{}}
	if data, err := os.ReadFile(st.path); err == nil {
		if err := json.Unmarshal(data, st); err != nil {
			logf("%s: unreadable state, starting over: %v", name, err)
		}
	}
	if st.Sources == nil {
		st.Sources = map[string]*sourceRec{}
	}
	if st.Content == nil {
		st.Content = map[string]*contentRec{}
	}
	if st.Wanted == nil {
		st.Wanted = map[string]time.Time{}
	}
	st.rebuild()
	g.aptSt[name] = st
	return st
}

// aptStateFor returns the remote's state, reset when the remote now
// points at a different upstream.
func (g *Gate) aptStateFor(cfg remote.Config) *aptState {
	st := g.aptState(cfg.Name)
	if cfg.URL == "" {
		return st
	}
	st.mu.Lock()
	if st.URL != "" && st.URL != cfg.URL {
		logf("%s: upstream changed, discarding earlier reviews", cfg.Name)
		st.Sources, st.Content, st.Wanted, st.Purged = map[string]*sourceRec{}, map[string]*contentRec{}, map[string]time.Time{}, 0
		st.known, st.loaded = map[uint64]struct{}{}, map[string]bool{}
		st.rebuild()
	}
	if st.URL != cfg.URL {
		st.URL = cfg.URL
		st.save()
	}
	st.mu.Unlock()
	return st
}

// rebuild recomputes the path lookup. Callers hold st.mu (or own st).
func (st *aptState) rebuild() {
	by := map[string]*PkgFindings{}
	for _, src := range st.Sources {
		for rel, pf := range src.Findings {
			if cur, ok := by[rel]; !ok || len(pf.Findings) > len(cur.Findings) {
				by[rel] = pf
			}
		}
	}
	st.byRel = by
}

func (st *aptState) save() {
	st.savedAt = time.Now()
	data, err := json.Marshal(st)
	if err == nil {
		err = writeFileAtomic(st.path, data)
	}
	if err != nil {
		logf("%s: saving state: %v", st.name, err)
	}
}

func (st *aptState) addKnown(key string, pkgs []apt.IndexedPackage) {
	for _, p := range pkgs {
		st.known[relKey(p.Rel)] = struct{}{}
	}
	st.loaded[key] = true
}

func digestOf(pkgs []apt.IndexedPackage) string {
	h := sha256.New()
	for _, p := range pkgs {
		h.Write([]byte(p.Rel))
		h.Write([]byte{0})
		h.Write([]byte(p.Version))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Applies implements apt.Gate.
func (g *Gate) Applies(cfg remote.Config) bool {
	// Offline (imported) remotes are gated like any other: they are
	// reviewed from what they hold, with the databases that travel in
	// transfer bundles.
	return g.policy().Active(cfg.Name)
}

// scanSource reviews one inventory, reusing the stored review when
// neither the inventory, the databases nor the policy changed.
func (g *Gate) scanSource(ctx context.Context, pol vuln.Policy, st *aptState, key, digest string, distro *vuln.Distro, pkgs []apt.IndexedPackage) (*sourceRec, error) {
	stamp := g.engine.Stamp(ctx)
	pk := policyKey(pol)
	st.mu.Lock()
	rec := st.Sources[key]
	if rec != nil && !rec.Content && rec.Digest == digest && rec.Stamp == stamp && rec.PolicyKey == pk {
		st.addKnown(key, pkgs)
		st.mu.Unlock()
		return rec, nil
	}
	st.mu.Unlock()

	seen := make(map[string]bool, len(pkgs))
	req := vuln.Request{Ecosystem: vuln.EcoDeb, Distro: distro, Compare: apt.CompareVersions, MinSeverity: lowestGated(pol)}
	// Package allow-lists are per binary and applied when serving; for
	// inheritance the question is whether the findings themselves refuse.
	req.Blocks = func(all []vuln.Finding) bool {
		kept, _ := trim(pol, all)
		return len(pol.Blocking(vuln.EcoDeb, "", kept)) > 0
	}
	byRel := make(map[string]apt.IndexedPackage, len(pkgs))
	for _, p := range pkgs {
		if seen[p.Rel] {
			continue
		}
		seen[p.Rel] = true
		byRel[p.Rel] = p
		req.Packages = append(req.Packages, vuln.Package{Key: p.Rel, Name: p.Package, Version: p.Version, Arch: p.Arch, SrcName: p.Source, SrcVersion: p.SourceVersion})
	}
	started := time.Now()
	res, err := g.engine.Scan(ctx, req)
	if err != nil {
		return nil, err
	}
	rec = &sourceRec{Digest: digest, Stamp: res.Stamp, PolicyKey: pk, Distro: distro, Packages: len(req.Packages), ScannedAt: time.Now().UTC(), Findings: map[string]*PkgFindings{}}
	for rel, all := range res.Findings {
		kept, total := trim(pol, all)
		if len(kept) == 0 {
			continue
		}
		p := byRel[rel]
		rec.Findings[rel] = &PkgFindings{Name: p.Package, Version: p.Version, Arch: p.Arch, Distro: distro.String(), Findings: kept, Total: total}
	}
	logf("%s: reviewed %s (%s): %d packages, %d with findings at gated severities, %s", st.name, key, distro, len(req.Packages), len(rec.Findings), time.Since(started).Round(time.Millisecond))
	st.mu.Lock()
	st.Sources[key] = rec
	st.rebuild()
	st.addKnown(key, pkgs)
	st.save()
	st.mu.Unlock()
	return rec, nil
}

// ReviewSuite implements apt.Gate for mirror syncs.
func (g *Gate) ReviewSuite(ctx context.Context, cfg remote.Config, suite apt.SuiteInfo, pkgs []apt.IndexedPackage) (map[string]string, bool, error) {
	pol := g.policy()
	st := g.aptStateFor(cfg)
	distro := distroOf(suite.Fields)
	if distro == nil {
		st.mu.Lock()
		st.Sources[suite.Key] = &sourceRec{Content: true, Packages: len(pkgs), ScannedAt: time.Now().UTC(), PolicyKey: policyKey(pol)}
		st.rebuild()
		st.addKnown(suite.Key, pkgs)
		st.save()
		st.mu.Unlock()
		return nil, pol.ContentScan, nil
	}
	st.scanMu.Lock()
	defer st.scanMu.Unlock()
	rec, err := g.scanSource(ctx, pol, st, suite.Key, digestOf(pkgs), distro, pkgs)
	if err != nil {
		if pol.Enforcing() && !pol.FailOpen {
			return nil, false, err
		}
		logf("%s: %s not reviewed: %v", cfg.Name, suite.Key, err)
		return nil, false, nil
	}
	blocked := map[string]string{}
	n := 0
	for rel, pf := range rec.Findings {
		if b := pol.Blocking(vuln.EcoDeb, pf.Name, pf.Findings); len(b) > 0 {
			n++
			if pol.Enforcing() {
				blocked[rel] = reason(pf.Name, pf.Version, b, pf.Fix)
			}
		}
	}
	if n > 0 {
		g.emit(Event{Action: "excluded", Remote: cfg.Name, Type: "apt", Package: fmt.Sprintf("%d package files", n), Path: suite.Key,
			Reason: "findings at gated severities", Reported: !pol.Enforcing()})
	}
	g.queueFixes(cfg.Name)
	return blocked, false, nil
}

func pkgOfRel(rel string) (name, version string) {
	base := path.Base(rel)
	for _, ext := range []string{".deb", ".udeb", ".ddeb"} {
		base = strings.TrimSuffix(base, ext)
	}
	parts := strings.Split(base, "_")
	if len(parts) >= 2 {
		return parts[0], parts[1]
	}
	return base, ""
}

func archOfRel(rel string) string {
	base := path.Base(rel)
	for _, ext := range []string{".deb", ".udeb", ".ddeb"} {
		base = strings.TrimSuffix(base, ext)
	}
	if i := strings.LastIndex(base, "_"); i >= 0 {
		return base[i+1:]
	}
	return ""
}

func componentOfRel(rel string) string {
	if strings.HasPrefix(rel, "pool/") {
		if parts := strings.SplitN(rel, "/", 3); len(parts) == 3 {
			return parts[1]
		}
	}
	return ""
}

// lookup returns the stored findings of rel and whether rel is listed in
// a reviewed inventory.
func (st *aptState) lookup(rel string) (*PkgFindings, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if pf, ok := st.byRel[rel]; ok {
		return pf, true
	}
	_, ok := st.known[relKey(rel)]
	return nil, ok
}

// contentOnly reports whether no suite of the remote has advisories.
func (st *aptState) contentOnly() bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.Sources) == 0 {
		return false
	}
	for _, s := range st.Sources {
		if !s.Content {
			return false
		}
	}
	return true
}

func (g *Gate) refuse(cfg remote.Config, pol vuln.Policy, st *aptState, rel string, pf *PkgFindings, blocking []vuln.Finding) error {
	msg := reason(pf.Name, pf.Version, blocking, pf.Fix)
	fix := ""
	if pf.Fix != nil {
		fix = pf.Fix.Offered
		if fix == "" {
			fix = pf.Fix.Version
		}
	}
	g.emit(Event{Action: "refused", Remote: cfg.Name, Type: "apt", Package: pf.Name, Version: pf.Version, Path: rel, Reason: msg, Fix: fix, Reported: !pol.Enforcing()})
	if !pol.Enforcing() {
		return nil
	}
	st.mu.Lock()
	_, had := st.Wanted[rel]
	st.Wanted[rel] = time.Now().UTC()
	st.mu.Unlock()
	if !had {
		g.queueFixes(cfg.Name)
	}
	return &apt.BlockedError{Reason: msg}
}

// CheckFile implements apt.Gate.
func (g *Gate) CheckFile(ctx context.Context, cfg remote.Config, rel string) error {
	pol := g.policy()
	st := g.aptStateFor(cfg)
	hold := func(why string) error {
		if pol.Enforcing() && !pol.FailOpen {
			return pendingErr(why)
		}
		return nil
	}
	pf, listed := st.lookup(rel)
	if pf != nil {
		if b := pol.Blocking(vuln.EcoDeb, pf.Name, pf.Findings); len(b) > 0 {
			return g.refuse(cfg, pol, st, rel, pf, b)
		}
		return nil
	}
	if cfg.Mirror != nil {
		st.mu.Lock()
		reviewed := true
		for _, suite := range cfg.Mirror.Suites {
			if _, ok := st.Sources[apt.MirrorSuiteDir(cfg.Mirror, suite)]; !ok {
				reviewed = false
				break
			}
		}
		st.mu.Unlock()
		if !reviewed {
			g.Kick()
			return hold("this mirror has not been reviewed yet; try again when the review has finished")
		}
		if st.contentOnly() {
			if pol.ContentScan {
				return apt.ErrNeedContent
			}
			return nil
		}
		if _, held := g.apt.CachedMeta(ctx, cfg, rel); held || listed {
			return nil
		}
		if pol.Enforcing() {
			return &apt.BlockedError{Reason: "vulnerability gate: " + path.Base(rel) + " is not part of the reviewed mirror snapshot"}
		}
		return nil
	}
	if listed {
		return nil
	}
	// Pull-through: find and review the index that lists the file. The
	// review outlives this request: a large index takes longer than apt
	// waits for an answer, so past that the client is told to retry.
	done := make(chan error, 1)
	go func() {
		dctx, cancel := context.WithTimeout(context.Background(), time.Hour)
		defer cancel()
		st.scanMu.Lock()
		err := g.discover(dctx, cfg, pol, st, rel)
		st.scanMu.Unlock()
		done <- err
	}()
	var err error
	select {
	case err = <-done:
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(g.patience):
		return hold("the package index is still being reviewed; retry shortly")
	}
	if err != nil {
		logf("%s: %s: %v", cfg.Name, rel, err)
		return hold(err.Error())
	}
	pf, listed = st.lookup(rel)
	switch {
	case pf != nil:
		if b := pol.Blocking(vuln.EcoDeb, pf.Name, pf.Findings); len(b) > 0 {
			return g.refuse(cfg, pol, st, rel, pf, b)
		}
		return nil
	case listed:
		return nil
	case st.contentOnly():
		// A vendor repository: no advisories, review the content.
		if pol.ContentScan {
			return apt.ErrNeedContent
		}
		return nil
	case len(g.apt.CachedReleaseDirs(cfg.Name)) == 0 && !strings.HasPrefix(rel, "pool/"):
		// No index has passed through and the path is not a
		// distribution archive's: a flat vendor repository whose
		// packages are fetched directly.
		if pol.ContentScan {
			return apt.ErrNeedContent
		}
		return nil
	}
	if pol.Enforcing() {
		return &apt.BlockedError{Reason: "vulnerability gate: " + path.Base(rel) + " is not listed in any package index of this remote; run apt-get update against this server first"}
	}
	return nil
}

// discover reviews the indexes of a pull-through remote that can list
// rel: those of the suites clients have used, for the file's component
// and architecture. When the file is still unknown the suites' Release
// files are refreshed once, since the upstream may have published since.
func (g *Gate) discover(ctx context.Context, cfg remote.Config, pol vuln.Policy, st *aptState, rel string) error {
	comp, arch := componentOfRel(rel), archOfRel(rel)
	for round := 0; round < 2; round++ {
		if _, listed := st.lookup(rel); listed {
			return nil
		}
		dirs := g.apt.CachedReleaseDirs(cfg.Name)
		if round == 1 {
			st.mu.Lock()
			recent := time.Since(st.lastRefresh) < time.Minute
			if !recent {
				st.lastRefresh = time.Now()
			}
			st.mu.Unlock()
			if recent {
				return nil
			}
			for _, dir := range dirs {
				if _, err := g.apt.FetchToCache(ctx, cfg, dir+"InRelease", ""); err != nil {
					_, _ = g.apt.FetchToCache(ctx, cfg, dir+"Release", "")
				}
			}
		}
		for _, dir := range dirs {
			if err := g.reviewDir(ctx, cfg, pol, st, dir, comp, arch); err != nil {
				return err
			}
		}
	}
	return nil
}

// reviewDir reviews the Packages indexes of one Release directory,
// narrowed to a component and architecture when given.
func (g *Gate) reviewDir(ctx context.Context, cfg remote.Config, pol vuln.Policy, st *aptState, dir, comp, arch string) error {
	return g.reviewDirWhere(ctx, cfg, pol, st, dir, comp, arch, nil)
}

// reviewHeldIndexes reviews the indexes clients have already downloaded
// through this server, without fetching any other.
func (g *Gate) reviewHeldIndexes(ctx context.Context, cfg remote.Config, pol vuln.Policy, st *aptState) {
	for _, dir := range g.apt.CachedReleaseDirs(cfg.Name) {
		data := g.apt.ReadRelease(ctx, cfg, dir)
		held := map[string]bool{}
		for _, idx := range apt.ReleaseIndexes(data) {
			if g.apt.HasBlob(ctx, idx.SHA256) {
				held[dir+path.Dir(idx.Path)] = true
			}
		}
		if len(held) == 0 {
			continue
		}
		if err := g.reviewDirWhere(ctx, cfg, pol, st, dir, "", "", func(key string) bool { return held[key] }); err != nil {
			logf("%s: reviewing %s: %v", cfg.Name, dir, err)
			return
		}
	}
}

// IndexServed implements apt.Gate: a client is running apt-get update
// through a pull-through remote. The indexes it downloads are reviewed
// right away, so the package requests that follow find a verdict.
func (g *Gate) IndexServed(cfg remote.Config, rel string) {
	if cfg.Mirror != nil {
		return
	}
	g.fixMu.Lock()
	key := "index:" + cfg.Name
	if g.fixPending[key] {
		g.fixMu.Unlock()
		return
	}
	g.fixPending[key] = true
	g.fixMu.Unlock()
	go func() {
		// apt fetches a suite's indexes in a burst; wait for it to end.
		time.Sleep(g.settle)
		g.fixMu.Lock()
		delete(g.fixPending, key)
		g.fixMu.Unlock()
		pol := g.policy()
		if !pol.Active(cfg.Name) {
			return
		}
		st := g.aptStateFor(cfg)
		ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
		defer cancel()
		st.scanMu.Lock()
		g.reviewHeldIndexes(ctx, cfg, pol, st)
		st.scanMu.Unlock()
	}()
}

// reviewDirWhere is reviewDir with an extra filter on the source key.
func (g *Gate) reviewDirWhere(ctx context.Context, cfg remote.Config, pol vuln.Policy, st *aptState, dir, comp, arch string, want func(key string) bool) error {
	data := g.apt.ReadRelease(ctx, cfg, dir)
	if data == nil {
		return nil
	}
	fields := apt.ReleaseFields(data)
	distro := distroOf(fields)
	if distro == nil {
		st.mu.Lock()
		if _, ok := st.Sources[dir]; !ok {
			st.Sources[dir] = &sourceRec{Content: true, ScannedAt: time.Now().UTC(), PolicyKey: policyKey(pol)}
			st.save()
		}
		st.mu.Unlock()
		return nil
	}
	st.mu.Lock()
	if rec, ok := st.Sources[dir]; ok && rec.Content {
		delete(st.Sources, dir) // the suite gained advisories (Release changed)
	}
	st.mu.Unlock()
	byHash := strings.EqualFold(fields["Acquire-By-Hash"], "yes")
	indexes := apt.ReleaseIndexes(data)
	// Pool directories do not always match component names (Debian's
	// security archive keeps main under pool/updates/main): only narrow
	// by component when the Release has one of that name.
	if comp != "" {
		known := false
		for _, idx := range indexes {
			if strings.HasPrefix(idx.Path, comp+"/") {
				known = true
				break
			}
		}
		if !known {
			comp = ""
		}
	}
	for _, idx := range indexes {
		// Installer components (udebs) are not offered through the gate.
		if !strings.Contains(idx.Path, "binary-") || strings.Contains(idx.Path, "debian-installer") {
			continue
		}
		if comp != "" && strings.Contains(idx.Path, "/") && !strings.HasPrefix(idx.Path, comp+"/") {
			continue
		}
		key := dir + path.Dir(idx.Path)
		if want != nil && !want(key) {
			continue
		}
		st.mu.Lock()
		rec := st.Sources[key]
		_, seenBefore := st.Sources[key]
		st.mu.Unlock()
		if arch != "" && arch != "all" && !strings.Contains(idx.Path, "binary-"+arch+"/") {
			continue
		}
		// An architecture-independent file is listed in every
		// architecture's index: use the ones already in play, amd64
		// otherwise.
		if arch == "all" && !seenBefore && !strings.Contains(idx.Path, "binary-amd64/") && !g.apt.HasBlob(ctx, idx.SHA256) {
			continue
		}
		stamp := g.engine.Stamp(ctx)
		if rec != nil && rec.Digest == idx.SHA256 && rec.Stamp == stamp && rec.PolicyKey == policyKey(pol) {
			st.mu.Lock()
			loaded := st.loaded[key]
			st.mu.Unlock()
			if loaded {
				continue
			}
		}
		if !g.apt.HasBlob(ctx, idx.SHA256) {
			src := dir + idx.Path
			if byHash {
				src = dir + path.Dir(idx.Path) + "/by-hash/SHA256/" + idx.SHA256
			}
			if _, err := g.apt.FetchToCache(ctx, cfg, src, idx.SHA256); err != nil {
				if errors.Is(err, apt.ErrPkgNotFound) {
					continue
				}
				return fmt.Errorf("fetching %s: %w", src, err)
			}
		}
		raw, err := g.apt.ReadBlob(ctx, idx.SHA256)
		if err != nil {
			return err
		}
		pkgs, err := apt.ParseIndex(idx.Path, raw, apt.PoolBase(dir))
		if err != nil {
			return fmt.Errorf("%s%s: %w", dir, idx.Path, err)
		}
		rec, err = g.scanSource(ctx, pol, st, key, idx.SHA256, distro, pkgs)
		if err != nil {
			return err
		}
		st.mu.Lock()
		if rec.Dir != dir || rec.Index != idx.Path {
			rec.Dir, rec.Index = dir, idx.Path
			st.save()
		}
		st.mu.Unlock()
		g.queueFixes(cfg.Name)
	}
	return nil
}

func mirrorDir(cfg remote.Config, suite string) string {
	return apt.MirrorSuiteDir(cfg.Mirror, suite)
}
