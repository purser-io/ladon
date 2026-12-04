package vulngate

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ladon/internal/apt"
	"ladon/internal/remote"
	"ladon/internal/vuln"
)

// Kick asks the scheduler to run a full re-check soon (policy changed, a
// mirror was found unreviewed).
func (g *Gate) Kick() {
	select {
	case g.kick <- struct{}{}:
	default:
	}
}

// RunScheduler keeps the databases fresh and re-checks everything held
// whenever they, or the policy, change. It returns when ctx is done.
func (g *Gate) RunScheduler(ctx context.Context, tick time.Duration) {
	if tick <= 0 {
		tick = 10 * time.Minute
	}
	t := time.NewTicker(tick)
	defer t.Stop()
	var lastUpdate time.Time
	first := time.After(20 * time.Second)
	for {
		trigger := "schedule"
		select {
		case <-ctx.Done():
			return
		case <-first:
			first = nil
			trigger = "startup"
		case <-g.kick:
			trigger = "policy"
			// Let a burst of changes settle.
			time.Sleep(2 * time.Second)
		case <-t.C:
		}
		pol := g.policy()
		if !pol.Enabled {
			continue
		}
		every := time.Duration(pol.DBUpdateHours) * time.Hour
		st := g.engine.Status(ctx)
		if !st.Updating && (!st.Ready || time.Since(lastUpdate) >= every) {
			// Without a route to the update servers this fails and the
			// databases already present stay in use.
			if _, err := g.engine.UpdateDBs(ctx); err != nil {
				logf("database update: %v", err)
			}
			lastUpdate = time.Now()
		}
		key := g.engine.Stamp(ctx) + "#" + policyKey(pol) + "#" + pol.Mode + fmt.Sprint(pol.IgnoreUnfixed, pol.AllowIDs, pol.AllowPackages, pol.ExemptRemotes, pol.ContentScan)
		if key == g.lastKey && trigger != "policy" {
			continue
		}
		if !g.engine.Status(ctx).Ready {
			continue
		}
		if err := g.RescanAll(ctx, trigger); err != nil {
			logf("re-check: %v", err)
			continue
		}
		g.lastKey = key
	}
}

// ErrRunning is returned when a full re-check is already in progress.
var ErrRunning = errors.New("a re-check is already running")

// RescanAll reviews everything every gated remote holds against the
// current databases and policy, and purges what is refused.
func (g *Gate) RescanAll(ctx context.Context, trigger string) error {
	g.runMu.Lock()
	if g.run.Running {
		g.runMu.Unlock()
		return ErrRunning
	}
	g.run = RunStatus{Running: true, StartedAt: time.Now().UTC(), Trigger: trigger, Phase: "starting"}
	g.runMu.Unlock()
	var errs []string
	purged, n := 0, 0
	for _, cfg := range g.remotes.List() {
		if ctx.Err() != nil {
			break
		}
		if !cfg.Enabled || !g.policy().Active(cfg.Name) {
			continue
		}
		var p int
		var err error
		switch cfg.Kind() {
		case remote.TypeAPT:
			g.setRun(func(r *RunStatus) { r.Phase = "reviewing " + cfg.Name })
			p, err = g.rescanApt(ctx, cfg)
		case remote.TypePyPI:
			g.setRun(func(r *RunStatus) { r.Phase = "reviewing " + cfg.Name })
			p, err = g.rescanPyPI(ctx, cfg)
		default:
			continue
		}
		n++
		purged += p
		if err != nil {
			errs = append(errs, cfg.Name+": "+err.Error())
		}
	}
	if ctx.Err() == nil && g.hosted != nil {
		g.setRun(func(r *RunStatus) { r.Phase = "reviewing hosted repositories" })
		p, err := g.rescanHosted(ctx)
		purged += p
		if err != nil {
			errs = append(errs, "hosted repositories: "+err.Error())
		}
	}
	g.setRun(func(r *RunStatus) {
		r.Running, r.Phase, r.FinishedAt = false, "", time.Now().UTC()
		r.Remotes, r.Purged, r.Error = n, purged, strings.Join(errs, "; ")
	})
	logf("re-check (%s): %d remotes, %d files purged", trigger, n, purged)
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// purge drops a held file that policy refuses.
func (g *Gate) purge(cfg remote.Config, st *aptState, rel, name, version, why string, individually bool) bool {
	if !g.apt.DropFile(cfg, rel) {
		return false
	}
	st.mu.Lock()
	st.Purged++
	st.Wanted[rel] = time.Now().UTC()
	st.mu.Unlock()
	if individually {
		g.emit(Event{Action: "purged", Remote: cfg.Name, Type: "apt", Package: name, Version: version, Path: rel, Reason: why})
	}
	return true
}

// rescanApt re-reviews an APT remote's inventories and purges held
// package files that are now refused.
func (g *Gate) rescanApt(ctx context.Context, cfg remote.Config) (int, error) {
	pol := g.policy()
	st := g.aptStateFor(cfg)
	purged := 0
	var purgedMu sync.Mutex
	note := func(n int) {
		if n > 20 {
			g.emit(Event{Action: "purged", Remote: cfg.Name, Type: "apt", Package: fmt.Sprintf("%d package files", n), Reason: "refused by vulnerability policy"})
		}
	}
	reviewHeld := func(rel string) {
		m, ok := g.apt.CachedMeta(ctx, cfg, rel)
		if !ok {
			return
		}
		err := g.ReviewContent(ctx, cfg, rel, m.Hash, m.Size)
		var be *apt.BlockedError
		if errors.As(err, &be) && !be.Pending {
			name, version := pkgOfRel(rel)
			purgedMu.Lock()
			individually := purged < 20
			purgedMu.Unlock()
			if g.purge(cfg, st, rel, name, version, be.Reason, individually) {
				purgedMu.Lock()
				purged++
				purgedMu.Unlock()
			}
		}
	}
	// reviewAll inspects held packages several at a time: unpacking is
	// what takes the time, and each package is independent.
	reviewAll := func(rels []string) {
		total := len(rels)
		var done atomic.Int64
		work := make(chan string)
		var wg sync.WaitGroup
		for i := 0; i < contentWorkers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for rel := range work {
					reviewHeld(rel)
					if n := done.Add(1); n%25 == 0 || int(n) == total {
						g.setRun(func(r *RunStatus) { r.Phase = fmt.Sprintf("inspecting %s: %d of %d packages", cfg.Name, n, total) })
					}
				}
			}()
		}
		for _, rel := range rels {
			if ctx.Err() != nil {
				break
			}
			work <- rel
		}
		close(work)
		wg.Wait()
	}
	if cfg.Mirror != nil {
		err := g.apt.MirrorInventory(ctx, cfg, func(suite apt.SuiteInfo, pkgs []apt.IndexedPackage) error {
			blocked, content, err := g.ReviewSuite(ctx, cfg, suite, pkgs)
			if err != nil {
				return err
			}
			for rel, why := range blocked {
				name, version := pkgOfRel(rel)
				if g.purge(cfg, st, rel, name, version, why, purged < 20) {
					purged++
				}
			}
			if content {
				rels := make([]string, 0, len(pkgs))
				for _, p := range pkgs {
					rels = append(rels, p.Rel)
				}
				reviewAll(rels)
				if ctx.Err() != nil {
					return ctx.Err()
				}
			}
			return nil
		})
		note(purged)
		st.mu.Lock()
		st.save()
		st.mu.Unlock()
		g.ResolveAptFixes(ctx, cfg.Name)
		return purged, err
	}
	// Pull-through: re-review the indexes already in play.
	st.mu.Lock()
	inPlay := map[string]bool{}
	for key, rec := range st.Sources {
		if !rec.Content {
			inPlay[key] = true
		}
	}
	// Forget what was known: indexes are re-read below.
	st.loaded = map[string]bool{}
	st.mu.Unlock()
	st.scanMu.Lock()
	var firstErr error
	for _, dir := range g.apt.CachedReleaseDirs(cfg.Name) {
		if err := g.reviewDirWhere(ctx, cfg, pol, st, dir, "", "", func(key string) bool { return inPlay[key] }); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	st.scanMu.Unlock()
	if firstErr != nil {
		return purged, firstErr
	}
	if pol.Enforcing() {
		st.mu.Lock()
		type hit struct {
			rel string
			pf  PkgFindings
			why string
		}
		var hits []hit
		for rel, pf := range st.byRel {
			if b := pol.Blocking(vuln.EcoDeb, pf.Name, pf.Findings); len(b) > 0 {
				hits = append(hits, hit{rel, *pf, reason(pf.Name, pf.Version, b, pf.Fix)})
			}
		}
		var held []string
		for _, rec := range st.Content {
			held = append(held, rec.Rel)
		}
		st.mu.Unlock()
		for _, h := range hits {
			if g.purge(cfg, st, h.rel, h.pf.Name, h.pf.Version, h.why, purged < 20) {
				purged++
			}
		}
		reviewAll(held)
	}
	note(purged)
	st.mu.Lock()
	st.save()
	st.mu.Unlock()
	g.ResolveAptFixes(ctx, cfg.Name)
	return purged, nil
}

// rescanHosted re-reviews every package of the hosted APT repositories
// and withdraws the ones that are now refused.
func (g *Gate) rescanHosted(ctx context.Context) (int, error) {
	repos, err := g.hosted.List()
	if err != nil {
		return 0, err
	}
	purged := 0
	for _, sum := range repos {
		if !g.policy().Active("hosted-" + sum.Name) {
			continue
		}
		repo, err := g.hosted.Get(sum.Name)
		if err != nil {
			continue
		}
		for _, p := range repo.Packages {
			if ctx.Err() != nil {
				return purged, ctx.Err()
			}
			err := g.ReviewUpload(ctx, sum.Name, path.Base(p.Filename), p.SHA256, p.Size)
			var be *apt.BlockedError
			if !errors.As(err, &be) {
				continue
			}
			if be.Pending {
				return purged, errors.New(be.Reason)
			}
			if err := g.hosted.RemovePackage(sum.Name, p.Distribution, p.Component, p.Architecture, p.Name, p.Version); err != nil {
				logf("hosted %s: withdrawing %s %s: %v", sum.Name, p.Name, p.Version, err)
				continue
			}
			purged++
			g.emit(Event{Action: "purged", Remote: "hosted-" + sum.Name, Type: "apt", Package: p.Name, Version: p.Version, Path: p.Filename, Reason: be.Reason})
		}
	}
	return purged, nil
}
