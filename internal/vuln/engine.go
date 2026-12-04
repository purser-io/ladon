package vuln

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrUnavailable means no verdict could be produced: a scanner is
// missing, has no database, or failed.
var ErrUnavailable = errors.New("vulnerability scan unavailable")

// Request is an inventory to assess.
type Request struct {
	Ecosystem string
	Distro    *Distro // required for deb
	Packages  []Package
	// Compare orders two versions of the ecosystem.
	Compare func(a, b string) int
	// MinSeverity drops findings below it (default medium).
	MinSeverity Severity
	// Blocks reports whether findings refuse a package under the
	// caller's policy. When set, older builds of a refused deb source
	// inherit its findings instead of being scanned.
	Blocks func(findings []Finding) bool
}

// Result holds the merged findings per package key. Packages without
// findings at medium severity or above are absent.
type Result struct {
	Findings map[string][]Finding
	// Stamp identifies the scanner databases that produced the result.
	Stamp string
}

// Status reports the scanners and the last database refresh.
type Status struct {
	Scanners     []ScannerInfo `json:"scanners"`
	Stamp        string        `json:"stamp"`
	Ready        bool          `json:"ready"`
	Problem      string        `json:"problem,omitempty"`
	LastUpdate   time.Time     `json:"lastUpdate,omitzero"`
	LastUpdateOK bool          `json:"lastUpdateOk"`
	UpdateError  string        `json:"updateError,omitempty"`
	Updating     bool          `json:"updating"`
}

// Engine runs the configured scanners.
type Engine struct {
	dir      string
	policies *PolicyStore
	scanners map[string]Scanner
	// chunk is the largest inventory handed to a scanner at once.
	chunk int

	runMu sync.Mutex // one scan batch at a time: the scanners are memory hungry

	mu         sync.Mutex
	infos      map[string]ScannerInfo
	infoAt     time.Time
	updating   bool
	lastUpdate time.Time
	updateErr  string
	// memo remembers deb verdicts per source version for memoStamp.
	memo      map[string][]Finding
	memoStamp string
}

// NewEngine creates an engine with its state under dir. Scanners that are
// not installed stay registered and report as unavailable.
func NewEngine(dir string, policies *PolicyStore, scanners ...Scanner) *Engine {
	e := &Engine{dir: dir, policies: policies, scanners: map[string]Scanner{}, chunk: 2000}
	for _, s := range scanners {
		e.scanners[s.Name()] = s
	}
	// Scratch files of scans cut short by a restart are of no use.
	_ = os.RemoveAll(filepath.Join(dir, "work"))
	_ = os.MkdirAll(filepath.Join(dir, "work"), 0o755)
	return e
}

// Policy returns the current policy.
func (e *Engine) Policy() Policy { return e.policies.Get() }

// Policies exposes the policy store.
func (e *Engine) Policies() *PolicyStore { return e.policies }

func (e *Engine) enabled() []Scanner {
	var out []Scanner
	for _, name := range e.Policy().Scanners {
		if s, ok := e.scanners[name]; ok {
			out = append(out, s)
		}
	}
	return out
}

func (e *Engine) info(ctx context.Context, fresh bool) map[string]ScannerInfo {
	e.mu.Lock()
	if !fresh && e.infos != nil && time.Since(e.infoAt) < time.Minute {
		out := e.infos
		e.mu.Unlock()
		return out
	}
	e.mu.Unlock()
	infos := map[string]ScannerInfo{}
	for name, s := range e.scanners {
		ictx, cancel := context.WithTimeout(ctx, 30*time.Second)
		infos[name] = s.Info(ictx)
		cancel()
	}
	e.mu.Lock()
	e.infos, e.infoAt = infos, time.Now()
	e.mu.Unlock()
	return infos
}

func stampOf(infos map[string]ScannerInfo, names []string) string {
	parts := []string{}
	for _, n := range names {
		i := infos[n]
		parts = append(parts, fmt.Sprintf("%s@%s", n, i.DBBuilt.UTC().Format(time.RFC3339)))
	}
	sort.Strings(parts)
	return strings.Join(parts, "|")
}

// Stamp identifies the databases of the enabled scanners; results carry
// it so that a database refresh invalidates them.
func (e *Engine) Stamp(ctx context.Context) string {
	return stampOf(e.info(ctx, false), e.Policy().Scanners)
}

// ready returns the enabled scanners, or why a scan cannot run.
func (e *Engine) ready(ctx context.Context) ([]Scanner, map[string]ScannerInfo, error) {
	scanners := e.enabled()
	if len(scanners) == 0 {
		return nil, nil, fmt.Errorf("%w: no scanner enabled", ErrUnavailable)
	}
	infos := e.info(ctx, false)
	for _, s := range scanners {
		i := infos[s.Name()]
		if !i.Available {
			return nil, nil, fmt.Errorf("%w: %s is not installed", ErrUnavailable, s.Name())
		}
		if !i.DBReady {
			return nil, nil, fmt.Errorf("%w: %s has no vulnerability database yet", ErrUnavailable, s.Name())
		}
	}
	return scanners, infos, nil
}

// Ready returns nil when every enabled scanner is installed and has a
// database, and an ErrUnavailable explaining what is missing otherwise.
func (e *Engine) Ready(ctx context.Context) error {
	_, _, err := e.ready(ctx)
	return err
}

// Refresh re-reads the scanners' state (after their databases were
// replaced from outside) and reports whether they are ready.
func (e *Engine) Refresh(ctx context.Context) error {
	e.info(ctx, true)
	return e.Ready(ctx)
}

// Status describes scanner availability.
func (e *Engine) Status(ctx context.Context) Status {
	infos := e.info(ctx, false)
	st := Status{Stamp: stampOf(infos, e.Policy().Scanners)}
	names := make([]string, 0, len(infos))
	for n := range infos {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		st.Scanners = append(st.Scanners, infos[n])
	}
	if _, _, err := e.ready(ctx); err != nil {
		st.Problem = strings.TrimPrefix(err.Error(), ErrUnavailable.Error()+": ")
	} else {
		st.Ready = true
	}
	e.mu.Lock()
	st.Updating, st.LastUpdate, st.UpdateError = e.updating, e.lastUpdate, e.updateErr
	st.LastUpdateOK = !e.lastUpdate.IsZero() && e.updateErr == ""
	e.mu.Unlock()
	return st
}

// UpdateDBs refreshes the databases of the enabled scanners and reports
// whether any changed. A scanner that cannot update keeps its old
// database; the error is returned once the others were tried.
func (e *Engine) UpdateDBs(ctx context.Context) (bool, error) {
	e.mu.Lock()
	if e.updating {
		e.mu.Unlock()
		return false, errors.New("a database update is already running")
	}
	e.updating = true
	e.mu.Unlock()
	before := e.Stamp(ctx)
	var errs []string
	for _, s := range e.enabled() {
		uctx, cancel := context.WithTimeout(ctx, 45*time.Minute)
		if err := s.UpdateDB(uctx); err != nil {
			errs = append(errs, err.Error())
		}
		cancel()
	}
	infos := e.info(ctx, true)
	after := stampOf(infos, e.Policy().Scanners)
	e.mu.Lock()
	e.updating = false
	e.lastUpdate = time.Now().UTC()
	e.updateErr = strings.Join(errs, "; ")
	e.mu.Unlock()
	if len(errs) > 0 {
		return before != after, errors.New(strings.Join(errs, "; "))
	}
	return before != after, nil
}

// Scan assesses an inventory with every enabled scanner and merges the
// findings. Any scanner failing fails the scan: a partial verdict would
// let through what the other scanner knows about.
func (e *Engine) Scan(ctx context.Context, req Request) (*Result, error) {
	scanners, infos, err := e.ready(ctx)
	if err != nil {
		return nil, err
	}
	if req.Ecosystem == EcoDeb && req.Distro == nil {
		return nil, errors.New("deb inventory needs a distribution")
	}
	if req.Compare == nil {
		req.Compare = LooseCompare
	}
	if req.MinSeverity == SevUnknown {
		req.MinSeverity = SevMedium
	}
	res := &Result{Findings: map[string][]Finding{}, Stamp: stampOf(infos, e.Policy().Scanners)}
	if len(req.Packages) == 0 {
		return res, nil
	}
	e.runMu.Lock()
	defer e.runMu.Unlock()
	work, err := os.MkdirTemp(filepath.Join(e.dir, "work"), "scan-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)
	if req.Ecosystem != EcoDeb {
		found, err := e.scanBatch(ctx, scanners, work, req, res.Stamp, req.Packages)
		if err != nil {
			return nil, err
		}
		res.Findings = found
		return res, nil
	}

	// Distribution advisories are written against source packages, and
	// one source builds many binaries (a kernel builds hundreds, each
	// matching thousands of advisories): scan one binary per source
	// package and version and apply the verdict to its siblings.
	reps, members := groupBySource(req.Packages)
	assign := func(rep Package, list []Finding) {
		if len(list) == 0 {
			return
		}
		for _, key := range members[rep.Key] {
			res.Findings[key] = list
		}
	}
	if req.Blocks == nil {
		found, err := e.scanBatch(ctx, scanners, work, req, res.Stamp, reps)
		if err != nil {
			return nil, err
		}
		for _, rep := range reps {
			assign(rep, found[rep.Key])
		}
		return res, nil
	}

	// Update pockets list every build of a package ever published (dozens
	// of kernels per flavour). A finding that affects a version is fixed
	// later or not at all, so it affects every older version too: scan
	// each source newest first, and once a version is refused its older
	// builds inherit the refusal (and the fix to reach) unscanned. This
	// may also refuse an old build for a flaw introduced after it, which
	// errs on the side the gate is for.
	srcVersion := func(p Package) string {
		if p.SrcVersion != "" {
			return p.SrcVersion
		}
		return p.Version
	}
	lines := map[string][]Package{}
	var order []string
	for _, rep := range reps {
		src := rep.SrcName
		if src == "" {
			src = rep.Name
		}
		if _, ok := lines[src]; !ok {
			order = append(order, src)
		}
		lines[src] = append(lines[src], rep)
	}
	for _, src := range order {
		l := lines[src]
		sort.SliceStable(l, func(i, j int) bool { return req.Compare(srcVersion(l[i]), srcVersion(l[j])) > 0 })
	}
	pos := make(map[string]int, len(lines))
	for round := 0; ; round++ {
		exact := round >= 40 // give up on rounds: scan what is left
		var batch []Package
		for _, src := range order {
			l := lines[src]
			switch {
			case pos[src] >= len(l):
			case exact:
				batch = append(batch, l[pos[src]:]...)
			default:
				batch = append(batch, l[pos[src]])
			}
		}
		if len(batch) == 0 {
			break
		}
		found, err := e.scanBatch(ctx, scanners, work, req, res.Stamp, batch)
		if err != nil {
			return nil, err
		}
		if exact {
			for _, rep := range batch {
				assign(rep, found[rep.Key])
			}
			break
		}
		for _, src := range order {
			l := lines[src]
			if pos[src] >= len(l) {
				continue
			}
			rep := l[pos[src]]
			list := found[rep.Key]
			assign(rep, list)
			pos[src]++
			if len(list) > 0 && req.Blocks(list) {
				for _, older := range l[pos[src]:] {
					assign(older, list)
				}
				pos[src] = len(l)
			}
		}
	}
	return res, nil
}

// scanBatch scans packages in chunks and returns merged findings by
// package key. Deb verdicts are remembered per source version, so the
// same build listed by several suites or remotes is scanned once per
// database version.
func (e *Engine) scanBatch(ctx context.Context, scanners []Scanner, work string, req Request, stamp string, pkgs []Package) (map[string][]Finding, error) {
	out := map[string][]Finding{}
	cacheKey := func(p Package) string {
		if req.Ecosystem != EcoDeb {
			return ""
		}
		src, ver := p.SrcName, p.SrcVersion
		if src == "" {
			src = p.Name
		}
		if ver == "" {
			ver = p.Version
		}
		return req.MinSeverity.String() + "\x00" + req.Distro.String() + "\x00" + src + "\x00" + ver
	}
	e.mu.Lock()
	if e.memoStamp != stamp || len(e.memo) > 400000 {
		e.memo, e.memoStamp = map[string][]Finding{}, stamp
	}
	var todo []Package
	for _, p := range pkgs {
		if k := cacheKey(p); k != "" {
			if list, ok := e.memo[k]; ok {
				if len(list) > 0 {
					out[p.Key] = list
				}
				continue
			}
		}
		todo = append(todo, p)
	}
	e.mu.Unlock()
	for start := 0; start < len(todo); start += e.chunk {
		end := min(start+e.chunk, len(todo))
		part := todo[start:end]
		installed := make(map[string]string, len(part))
		for _, p := range part {
			// Fixed versions are stated in the source package's versions.
			installed[p.Key] = p.Version
			if p.SrcVersion != "" {
				installed[p.Key] = p.SrcVersion
			}
		}
		var mu sync.Mutex
		var raw []rawFinding
		var firstErr error
		var wg sync.WaitGroup
		for _, s := range scanners {
			wg.Add(1)
			go func(s Scanner) {
				defer wg.Done()
				found, err := e.scanChunk(ctx, s, work, req, part)
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					if firstErr == nil {
						firstErr = err
					}
					return
				}
				raw = append(raw, found...)
			}(s)
		}
		wg.Wait()
		if firstErr != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, fmt.Errorf("%w: %v", ErrUnavailable, firstErr)
		}
		merged := merge(raw, installed, req.Compare)
		e.mu.Lock()
		for _, p := range part {
			list := merged[p.Key]
			if len(list) > 0 {
				out[p.Key] = list
			}
			if k := cacheKey(p); k != "" {
				e.memo[k] = list
			}
		}
		e.mu.Unlock()
	}
	return out, nil
}

// groupBySource picks one representative per source package and version
// (the binary named like the source when there is one) and returns the
// representatives with, for each, the keys of every package it stands for.
func groupBySource(pkgs []Package) ([]Package, map[string][]string) {
	type group struct {
		rep  Package
		keys []string
	}
	index := map[string]int{}
	var groups []*group
	for _, p := range pkgs {
		src, ver := p.SrcName, p.SrcVersion
		if src == "" {
			src = p.Name
		}
		if ver == "" {
			ver = p.Version
		}
		id := src + "\x00" + ver
		i, ok := index[id]
		if !ok {
			index[id] = len(groups)
			groups = append(groups, &group{rep: p})
			i = len(groups) - 1
		} else if p.Name == src && groups[i].rep.Name != src {
			groups[i].rep = p
		}
		groups[i].keys = append(groups[i].keys, p.Key)
	}
	reps := make([]Package, len(groups))
	members := make(map[string][]string, len(groups))
	for i, g := range groups {
		key := "g" + strconv.Itoa(i)
		g.rep.Key = key
		reps[i] = g.rep
		members[key] = g.keys
	}
	return reps, members
}

func (e *Engine) scanChunk(ctx context.Context, s Scanner, work string, req Request, part []Package) ([]rawFinding, error) {
	doc, err := buildSBOM(s.flavor(), req.Ecosystem, req.Distro, part)
	if err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(work, s.Name()+"-*.cdx.json")
	if err != nil {
		return nil, err
	}
	path := f.Name()
	defer os.Remove(path)
	if _, err := f.Write(doc); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	sctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
	defer cancel()
	found, err := s.ScanSBOM(sctx, path, req.MinSeverity)
	if err != nil {
		return nil, err
	}
	out := found[:0]
	for _, r := range found {
		// bom-ref "p<n>" back to the caller's key.
		if !strings.HasPrefix(r.Key, "p") {
			continue
		}
		n := 0
		ok := len(r.Key) > 1
		for _, c := range r.Key[1:] {
			if c < '0' || c > '9' {
				ok = false
				break
			}
			n = n*10 + int(c-'0')
		}
		if !ok || n >= len(part) {
			continue
		}
		r.Key = part[n].Key
		out = append(out, r)
	}
	return out, nil
}
