// Package vulngate applies the vulnerability policy to what Ladon pulls
// through, mirrors and keeps: APT remotes and the PyPI proxy. It records
// findings per remote, refuses and purges blocked packages, and works out
// whether the fixed version of each blocked package is available.
package vulngate

import (
	"context"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"ladon/internal/apt"
	"ladon/internal/pypi"
	"ladon/internal/remote"
	"ladon/internal/vuln"
)

// maxStored caps the findings kept per package; Total keeps the count.
const maxStored = 25

// Event records one enforcement action for the activity list and audit log.
type Event struct {
	Time     time.Time `json:"time"`
	Action   string    `json:"action"` // refused, purged, excluded, fix-fetched, fix-missing
	Remote   string    `json:"remote"`
	Type     string    `json:"type"` // apt or pypi
	Package  string    `json:"package"`
	Version  string    `json:"version,omitempty"`
	Path     string    `json:"path,omitempty"`
	Reason   string    `json:"reason,omitempty"`
	Fix      string    `json:"fix,omitempty"`
	Reported bool      `json:"reported,omitempty"` // report mode: recorded, not enforced
}

// FixInfo says whether the version that fixes a blocked package can be
// obtained from this server.
type FixInfo struct {
	// Version is the lowest version that clears every blocking finding
	// with a stated fix; empty when none states one.
	Version string `json:"version,omitempty"`
	// Available is true when a version at or above it, itself allowed,
	// is offered by a remote here.
	Available bool   `json:"available"`
	Remote    string `json:"remote,omitempty"`
	Path      string `json:"path,omitempty"`
	// Offered is the version found (the newest allowed one).
	Offered string `json:"offered,omitempty"`
	// Held is true when that file is already stored here.
	Held      bool      `json:"held,omitempty"`
	Note      string    `json:"note,omitempty"`
	CheckedAt time.Time `json:"checkedAt,omitzero"`
}

// PkgFindings are the stored findings of one package file or version.
type PkgFindings struct {
	Name     string         `json:"name"`
	Version  string         `json:"version"`
	Arch     string         `json:"arch,omitempty"`
	Distro   string         `json:"distro,omitempty"`
	Findings []vuln.Finding `json:"findings"`
	Total    int            `json:"total"`
	Fix      *FixInfo       `json:"fix,omitempty"`
}

// Gate implements apt.Gate and pypi.Gate.
type Gate struct {
	engine  *vuln.Engine
	dir     string
	remotes *remote.Store
	apt     *apt.Proxy
	pypi    *pypi.Proxy
	hosted  *apt.Service
	onEvent func(Event)

	mu     sync.Mutex
	aptSt  map[string]*aptState
	pypiSt map[string]*pypiState
	events []Event

	fixMu      sync.Mutex
	fixPending map[string]bool

	// patience is how long a package request waits for an index review
	// before the client is asked to retry (apt gives up after 30 s);
	// settle is the pause before reviewing freshly served indexes.
	patience time.Duration
	settle   time.Duration

	runMu   sync.Mutex
	run     RunStatus
	kick    chan struct{}
	lastKey string
}

// New creates the gate. State lives under dir.
func New(engine *vuln.Engine, dir string, remotes *remote.Store, aptProxy *apt.Proxy, pypiProxy *pypi.Proxy) *Gate {
	g := &Gate{engine: engine, dir: dir, remotes: remotes, apt: aptProxy, pypi: pypiProxy,
		aptSt: map[string]*aptState{}, pypiSt: map[string]*pypiState{}, fixPending: map[string]bool{}, kick: make(chan struct{}, 1),
		patience: 20 * time.Second, settle: 3 * time.Second}
	_ = os.MkdirAll(filepath.Join(dir, "apt"), 0o755)
	_ = os.MkdirAll(filepath.Join(dir, "pypi"), 0o755)
	_ = os.MkdirAll(filepath.Join(dir, "sbom"), 0o755)
	if data, err := os.ReadFile(filepath.Join(dir, "events.json")); err == nil {
		_ = json.Unmarshal(data, &g.events)
	}
	return g
}

// Engine exposes the scanner engine.
func (g *Gate) Engine() *vuln.Engine { return g.engine }

// SetHosted gives the gate the hosted APT repositories, so that what
// they keep is re-reviewed with everything else.
func (g *Gate) SetHosted(svc *apt.Service) { g.hosted = svc }

// OnEvent registers a callback for enforcement events (audit logging).
func (g *Gate) OnEvent(fn func(Event)) { g.onEvent = fn }

func (g *Gate) policy() vuln.Policy { return g.engine.Policy() }

// policyKey changes whenever stored findings must be recomputed.
func policyKey(p vuln.Policy) string {
	// Allow-lists and ignoreUnfixed are part of it because older builds
	// inherit findings from the newest refused one: what refuses that
	// one decides what was scanned.
	return strings.Join(p.Severities, ",") + "|" + strings.Join(p.Scanners, ",") + "|" + strings.Join(p.AllowIDs, ",") + "|" + fmt.Sprint(p.IgnoreUnfixed)
}

func (g *Gate) emit(ev Event) {
	ev.Time = time.Now().UTC()
	g.mu.Lock()
	g.events = append(g.events, ev)
	if len(g.events) > 500 {
		g.events = g.events[len(g.events)-500:]
	}
	data, _ := json.Marshal(g.events)
	g.mu.Unlock()
	_ = writeFileAtomic(filepath.Join(g.dir, "events.json"), data)
	if g.onEvent != nil {
		g.onEvent(ev)
	}
}

// Events returns recent enforcement events, newest first.
func (g *Gate) Events(limit int) []Event {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]Event, 0, len(g.events))
	for i := len(g.events) - 1; i >= 0 && (limit <= 0 || len(out) < limit); i-- {
		out = append(out, g.events[i])
	}
	return out
}

func writeFileAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func relKey(rel string) uint64 {
	h := fnv.New64a()
	h.Write([]byte(rel))
	return h.Sum64()
}

// reason renders blocking findings as one line for clients and logs.
func reason(name, version string, blocking []vuln.Finding, fix *FixInfo) string {
	// A content review reports the same advisory once per bundled binary.
	var ids []string
	seen := map[string]bool{}
	for _, f := range blocking {
		if !seen[f.ID] {
			seen[f.ID] = true
			ids = append(ids, f.ID+" ("+f.Severity+")")
		}
	}
	if len(ids) > 3 {
		ids = append(ids[:3], fmt.Sprintf("and %d more", len(ids)-3))
	}
	msg := fmt.Sprintf("%s %s is blocked by vulnerability policy: %s", name, version, strings.Join(ids, ", "))
	// The stated fix is a version of the package itself, or, for a
	// content finding, of the library bundled inside it.
	fixed, bundled := "", ""
	for _, f := range blocking {
		if f.FixedVersion == "" {
			continue
		}
		if f.Component != "" {
			lib, _, _ := strings.Cut(f.Component, " ")
			bundled = lib + " " + f.FixedVersion
		} else {
			fixed = f.FixedVersion
		}
	}
	switch {
	case fix != nil && fix.Available:
		msg += fmt.Sprintf("; use %s", fix.Offered)
		if fix.Remote != "" {
			msg += " from " + fix.Remote
		}
	case fix != nil && fix.Version != "":
		msg += fmt.Sprintf("; fixed in %s", fix.Version)
		if fix.Note != "" {
			msg += " (" + fix.Note + ")"
		}
	case fixed != "":
		msg += "; fixed in " + fixed
	case bundled != "":
		msg += "; needs a build of the package with " + bundled + " or later"
	default:
		msg += "; no fixed version is published"
	}
	return msg
}

// lowestGated is the least severe level the policy acts on.
func lowestGated(p vuln.Policy) vuln.Severity {
	lowest := vuln.SevCritical
	for _, s := range p.Severities {
		if v := vuln.ParseSeverity(s); v < lowest {
			lowest = v
		}
	}
	return lowest
}

// trim keeps the findings a policy could act on, most severe first.
func trim(p vuln.Policy, all []vuln.Finding) ([]vuln.Finding, int) {
	lowest := lowestGated(p)
	kept := make([]vuln.Finding, 0, len(all))
	for _, f := range all {
		if f.Sev() >= lowest {
			kept = append(kept, f)
		}
	}
	total := len(kept)
	if len(kept) > maxStored {
		kept = kept[:maxStored]
	}
	return kept, total
}

// pendingErr is the refusal used while no verdict exists.
func pendingErr(why string) *apt.BlockedError {
	return &apt.BlockedError{Reason: "vulnerability gate: " + why, Pending: true}
}

func logf(format string, args ...interface{}) { log.Printf("vulngate: "+format, args...) }

// distroOf maps Release fields to the distribution whose advisories
// cover the suite, or nil for repositories nobody publishes advisories
// for (vendor repositories).
func distroOf(fields map[string]string) *vuln.Distro {
	origin := strings.ToLower(fields["Origin"])
	label := strings.ToLower(fields["Label"])
	codename := strings.ToLower(fields["Codename"])
	if codename == "" {
		codename = strings.ToLower(fields["Suite"])
	}
	// "noble-updates", "bookworm-security" -> the release name.
	base, _, _ := strings.Cut(codename, "-")
	base = strings.TrimSuffix(base, "/updates")
	version := fields["Version"]
	switch {
	case origin == "ubuntu" && (label == "ubuntu" || label == ""):
		if version == "" {
			version = ubuntuVersions[base]
		}
		// "24.04.1" style point releases still use the base advisories.
		if parts := strings.Split(version, "."); len(parts) > 2 {
			version = parts[0] + "." + parts[1]
		}
		if version == "" {
			return nil
		}
		return &vuln.Distro{ID: "ubuntu", Version: version, Codename: base}
	case origin == "debian" && strings.HasPrefix(label, "debian"):
		if v := debianVersions[base]; v != "" {
			version = v
		} else if major, _, ok := strings.Cut(version, "."); ok {
			version = major
		}
		if version == "" {
			return nil
		}
		return &vuln.Distro{ID: "debian", Version: version, Codename: base}
	}
	return nil
}

var ubuntuVersions = map[string]string{
	"trusty": "14.04", "xenial": "16.04", "bionic": "18.04", "focal": "20.04", "jammy": "22.04",
	"noble": "24.04", "oracular": "24.10", "plucky": "25.04", "questing": "25.10", "resolute": "26.04",
}

var debianVersions = map[string]string{
	"stretch": "9", "buster": "10", "bullseye": "11", "bookworm": "12", "trixie": "13", "forky": "14",
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// RunStatus describes the last (or running) full re-check.
type RunStatus struct {
	Running    bool      `json:"running"`
	Phase      string    `json:"phase,omitempty"`
	StartedAt  time.Time `json:"startedAt,omitzero"`
	FinishedAt time.Time `json:"finishedAt,omitzero"`
	Trigger    string    `json:"trigger,omitempty"`
	Remotes    int       `json:"remotes"`
	Purged     int       `json:"purged"`
	Error      string    `json:"error,omitempty"`
}

func (g *Gate) setRun(fn func(r *RunStatus)) {
	g.runMu.Lock()
	fn(&g.run)
	g.runMu.Unlock()
}

// Run returns the state of the last full re-check.
func (g *Gate) Run() RunStatus {
	g.runMu.Lock()
	defer g.runMu.Unlock()
	return g.run
}

var _ = context.Background
