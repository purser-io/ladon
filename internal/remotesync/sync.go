// Package remotesync refreshes pull-through caches on demand ("sync now")
// and on a per-remote schedule. APT remotes revalidate every cached index
// file (pool files are immutable); model remotes re-read upstream metadata
// for every cached repository and optionally re-download files that were
// cached before the upstream changed. Other archive formats hook in the
// same way.
package remotesync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"ladon/internal/apt"
	"ladon/internal/lockfile"
	"ladon/internal/pypi"
	"ladon/internal/remote"
	"ladon/internal/repo"
)

// Errors.
var (
	ErrRunning  = errors.New("a sync is already running for this remote")
	ErrOffline  = errors.New("offline remotes never contact the upstream")
	ErrDisabled = errors.New("remote is disabled")
)

// Report is the state of the last (or current) sync of a remote.
type Report struct {
	Remote     string    `json:"remote"`
	Trigger    string    `json:"trigger,omitempty"` // manual | scheduled
	Running    bool      `json:"running"`
	StartedAt  time.Time `json:"startedAt,omitzero"`
	FinishedAt time.Time `json:"finishedAt,omitzero"`
	Phase      string    `json:"phase,omitempty"`
	Done       int       `json:"done"`
	Total      int       `json:"total"`
	Checked    int       `json:"checked"`
	Updated    int       `json:"updated"`
	Unchanged  int       `json:"unchanged"`
	Removed    int       `json:"removed"`
	Failed     int       `json:"failed"`
	Prefetched int       `json:"prefetched"`
	Bytes      int64     `json:"bytes"`
	Errors     []string  `json:"errors,omitempty"`
	Error      string    `json:"error,omitempty"`
	// Mirror holds the detailed result of an APT mirror sync.
	Mirror *apt.MirrorResult `json:"mirror,omitempty"`
	// NextAt is the next scheduled run, when a schedule is set.
	NextAt *time.Time `json:"nextAt,omitempty"`
}

// Syncer runs and schedules cache refreshes.
type Syncer struct {
	remotes *remote.Manager
	apt     *apt.Proxy
	pypi    *pypi.Proxy
	root    string // remotes cache root

	mu      sync.Mutex
	running map[string]*Report
}

// New creates a Syncer. root is the remotes cache directory.
func New(remotes *remote.Manager, aptProxy *apt.Proxy, root string) *Syncer {
	return &Syncer{remotes: remotes, apt: aptProxy, root: root, running: map[string]*Report{}}
}

// SetPyPI enables syncing of pypi remotes (cached project indexes).
func (s *Syncer) SetPyPI(p *pypi.Proxy) { s.pypi = p }

func (s *Syncer) reportPath(name string) string { return filepath.Join(s.root, name, "sync.json") }

func (s *Syncer) persist(r *Report) {
	cp := *r
	data, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(s.reportPath(r.Remote)), 0o755); err != nil {
		return
	}
	tmp := s.reportPath(r.Remote) + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err == nil {
		_ = os.Rename(tmp, s.reportPath(r.Remote))
	}
}

func (s *Syncer) load(name string) Report {
	var r Report
	data, err := os.ReadFile(s.reportPath(name))
	if err != nil || json.Unmarshal(data, &r) != nil {
		return Report{Remote: name}
	}
	// A report left "running" by a crashed replica is treated as finished.
	if r.Running && time.Since(r.StartedAt) > 6*time.Hour {
		r.Running = false
		r.Error = "sync did not finish"
	}
	return r
}

// Status returns the current or last report for a remote.
func (s *Syncer) Status(name string) Report {
	s.mu.Lock()
	cur, ok := s.running[name]
	var out Report
	if ok {
		out = *cur
		out.Errors = append([]string{}, cur.Errors...)
	}
	s.mu.Unlock()
	if !ok {
		out = s.load(name)
	}
	if cfg, err := s.remotes.Store().Get(name); err == nil && cfg.SyncInterval > 0 && cfg.Enabled && !cfg.Offline {
		next := s.nextRun(cfg, out)
		out.NextAt = &next
	}
	return out
}

func (s *Syncer) nextRun(cfg remote.Config, last Report) time.Time {
	interval := time.Duration(cfg.SyncInterval) * time.Second
	base := last.FinishedAt
	if last.Running {
		base = last.StartedAt
	}
	if base.IsZero() {
		base = cfg.UpdatedAt
	}
	return base.Add(interval)
}

// Start launches a sync in the background and returns its initial report.
func (s *Syncer) Start(name, trigger string) (*Report, error) {
	cfg, err := s.remotes.Store().Get(name)
	if err != nil {
		return nil, err
	}
	if cfg.Offline {
		return nil, ErrOffline
	}
	if !cfg.Enabled {
		return nil, ErrDisabled
	}
	s.mu.Lock()
	if _, ok := s.running[name]; ok {
		s.mu.Unlock()
		return nil, ErrRunning
	}
	unlock, ok, lerr := lockfile.TryLock(filepath.Join(s.root, "..", ".locks", "sync-"+name+".lock"))
	if lerr == nil && !ok {
		s.mu.Unlock()
		return nil, ErrRunning
	}
	rep := &Report{Remote: name, Trigger: trigger, Running: true, StartedAt: time.Now().UTC(), Phase: "starting"}
	s.running[name] = rep
	// Snapshot for the caller before the goroutine can start mutating rep.
	out := *rep
	s.mu.Unlock()
	s.persist(rep)
	go func() {
		defer func() {
			if unlock != nil {
				unlock()
			}
		}()
		s.run(cfg, rep)
	}()
	return &out, nil
}

func (s *Syncer) update(rep *Report, fn func(r *Report)) {
	s.mu.Lock()
	fn(rep)
	s.mu.Unlock()
}

func (s *Syncer) fail(rep *Report, path string, err error) {
	s.update(rep, func(r *Report) {
		r.Failed++
		if len(r.Errors) < 20 {
			r.Errors = append(r.Errors, fmt.Sprintf("%s: %v", path, err))
		}
	})
}

func (s *Syncer) run(cfg remote.Config, rep *Report) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Hour)
	defer cancel()
	defer func() {
		if p := recover(); p != nil {
			s.update(rep, func(r *Report) { r.Error = fmt.Sprintf("panic: %v", p) })
		}
		s.update(rep, func(r *Report) {
			r.Running = false
			r.FinishedAt = time.Now().UTC()
			r.Phase = "finished"
		})
		s.persist(rep)
		s.mu.Lock()
		delete(s.running, cfg.Name)
		s.mu.Unlock()
		log.Printf("remote %s: sync %s finished: %d checked, %d updated, %d unchanged, %d removed, %d failed, %d prefetched", cfg.Name, rep.Trigger, rep.Checked, rep.Updated, rep.Unchanged, rep.Removed, rep.Failed, rep.Prefetched)
	}()
	switch cfg.Kind() {
	case remote.TypeAPT:
		s.syncAPT(ctx, cfg, rep)
	case remote.TypePyPI:
		s.syncPyPI(ctx, cfg, rep)
	default:
		s.syncModels(ctx, cfg, rep)
	}
}

// syncAPT revalidates every cached index file. Pool files never change.
func (s *Syncer) syncAPT(ctx context.Context, cfg remote.Config, rep *Report) {
	if cfg.Mirror != nil {
		s.mirrorAPT(ctx, cfg, rep)
		return
	}
	paths, err := s.apt.IndexPaths(cfg.Name)
	if err != nil {
		s.update(rep, func(r *Report) { r.Error = err.Error() })
		return
	}
	sort.Strings(paths)
	s.update(rep, func(r *Report) { r.Total = len(paths); r.Phase = "revalidating indexes" })
	for _, p := range paths {
		if ctx.Err() != nil {
			return
		}
		state, err := s.apt.Refresh(ctx, cfg, p)
		s.update(rep, func(r *Report) { r.Done++; r.Checked++ })
		if err != nil {
			s.fail(rep, p, err)
			continue
		}
		s.update(rep, func(r *Report) {
			switch state {
			case "updated":
				r.Updated++
			case "removed":
				r.Removed++
			default:
				r.Unchanged++
			}
		})
		s.persist(rep)
	}
}

// mirrorAPT downloads the configured suites completely (mirror mode).
func (s *Syncer) mirrorAPT(ctx context.Context, cfg remote.Config, rep *Report) {
	last := time.Now()
	res, err := s.apt.Mirror(ctx, cfg, func(phase string, done, total int, bytes int64) {
		s.update(rep, func(r *Report) { r.Phase = phase; r.Done = done; r.Total = total; r.Bytes = bytes })
		if time.Since(last) > 5*time.Second {
			last = time.Now()
			s.persist(rep)
		}
	})
	if res != nil {
		s.update(rep, func(r *Report) {
			r.Checked = res.Packages
			r.Updated = res.Downloaded
			r.Unchanged = res.Present
			r.Removed = res.Pruned
			r.Failed = res.Failed
			r.Bytes = res.Bytes
			r.Mirror = res
			if len(res.Errors) > 0 {
				r.Errors = append(r.Errors, res.Errors...)
			}
		})
	}
	if err != nil {
		s.update(rep, func(r *Report) { r.Error = err.Error() })
	}
}

// syncPyPI revalidates every cached project index.
func (s *Syncer) syncPyPI(ctx context.Context, cfg remote.Config, rep *Report) {
	if s.pypi == nil {
		s.update(rep, func(r *Report) { r.Error = "pypi sync not available" })
		return
	}
	projects := s.pypi.CachedProjects(cfg.Name)
	s.update(rep, func(r *Report) { r.Total = len(projects); r.Phase = "revalidating project indexes" })
	s.pypi.Sync(ctx, cfg, func(project, state string, err error) {
		s.update(rep, func(r *Report) { r.Done++; r.Checked++ })
		if err != nil {
			s.fail(rep, project, err)
			return
		}
		s.update(rep, func(r *Report) {
			switch state {
			case "updated":
				r.Updated++
			case "removed":
				r.Removed++
			default:
				r.Unchanged++
			}
		})
		s.persist(rep)
	})
}

// syncModels refreshes metadata of every cached repository and, when the
// upstream changed and prefetch is on, re-downloads previously cached files.
func (s *Syncer) syncModels(ctx context.Context, cfg remote.Config, rep *Report) {
	var hits []remote.Hit
	for _, h := range s.remotes.Cached() {
		if h.Remote.Name == cfg.Name {
			hits = append(hits, h)
		}
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].Meta.ID < hits[j].Meta.ID })
	s.update(rep, func(r *Report) { r.Total = len(hits); r.Phase = "refreshing metadata" })
	for _, h := range hits {
		if ctx.Err() != nil {
			return
		}
		m := h.Meta
		res, err := s.remotes.Refresh(ctx, cfg, m.Type, m.Namespace, m.Name)
		s.update(rep, func(r *Report) { r.Done++; r.Checked++ })
		if err != nil {
			if errors.Is(err, repo.ErrNotFound) {
				s.update(rep, func(r *Report) { r.Removed++ })
			} else {
				s.fail(rep, m.ID, err)
			}
			continue
		}
		if !res.Changed {
			s.update(rep, func(r *Report) { r.Unchanged++ })
			s.persist(rep)
			continue
		}
		s.update(rep, func(r *Report) { r.Updated++ })
		if cfg.SyncPrefetch {
			s.update(rep, func(r *Report) { r.Phase = "re-downloading " + m.ID })
			for _, p := range res.PreviouslyCached {
				if ctx.Err() != nil {
					return
				}
				n, err := s.remotes.Prefetch(ctx, res.Hit, p)
				if err != nil {
					if errors.Is(err, repo.ErrFileMissing) {
						continue // gone upstream
					}
					s.fail(rep, m.ID+"/"+p, err)
					continue
				}
				s.update(rep, func(r *Report) { r.Prefetched++; r.Bytes += n })
			}
			s.update(rep, func(r *Report) { r.Phase = "refreshing metadata" })
		}
		s.persist(rep)
	}
}

// RunScheduler starts due syncs until ctx is cancelled, checking every tick.
func (s *Syncer) RunScheduler(ctx context.Context, tick time.Duration) {
	if tick <= 0 {
		tick = time.Minute
	}
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		s.runDue()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Syncer) runDue() {
	for _, cfg := range s.remotes.Store().List() {
		if cfg.SyncInterval <= 0 || !cfg.Enabled || cfg.Offline {
			continue
		}
		last := s.Status(cfg.Name)
		if last.Running {
			continue
		}
		if time.Now().Before(s.nextRun(cfg, last)) {
			continue
		}
		if _, err := s.Start(cfg.Name, "scheduled"); err != nil && !errors.Is(err, ErrRunning) {
			log.Printf("remote %s: scheduled sync: %v", cfg.Name, err)
		}
	}
}
