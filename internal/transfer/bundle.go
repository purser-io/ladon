package transfer

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"ladon/internal/apt"
	"ladon/internal/lockfile"
	"ladon/internal/remote"
	"ladon/internal/repo"
	"ladon/internal/storage"
)

// ManifestVersion is bumped on incompatible bundle changes.
const ManifestVersion = 1

// RepoEntry is one repository's metadata and file index.
type RepoEntry struct {
	Meta  repo.Meta       `json:"meta"`
	Files []repo.FileInfo `json:"files"`
}

// RemoteEntry is a remote's config (without secrets) and its cached repositories.
type RemoteEntry struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	URL         string `json:"url"`
	Description string `json:"description,omitempty"`
	// Mirror carries an APT mirror's settings so the importing instance
	// serves the same suites (offline) and replaces its snapshot.
	Mirror       *remote.APTMirror `json:"mirror,omitempty"`
	Repositories []RepoEntry       `json:"repositories,omitempty"` // huggingface caches
	AptFiles     []apt.CachedFile  `json:"aptFiles,omitempty"`     // apt caches
}

// BlobRef lists a blob carried in the bundle.
type BlobRef struct {
	Hash string `json:"hash"`
	Size int64  `json:"size"`
}

// Manifest describes a bundle.
type Manifest struct {
	Version         int           `json:"version"`
	ID              string        `json:"id"`
	Sequence        int           `json:"sequence"`
	Mode            string        `json:"mode"`
	BaselineID      string        `json:"baselineId,omitempty"`
	Label           string        `json:"label,omitempty"`
	Profile         string        `json:"profile,omitempty"`
	Selection       *Selection    `json:"selection,omitempty"`
	DeltaKey        string        `json:"deltaKey,omitempty"`
	Sources         *Sources      `json:"sources,omitempty"`
	Databases       []ExtraFile   `json:"databases,omitempty"`
	CreatedAt       time.Time     `json:"createdAt"`
	SourceInstance  string        `json:"sourceInstance"`
	Repositories    []RepoEntry   `json:"repositories"`
	Remotes         []RemoteEntry `json:"remotes"`
	AptRepos        []apt.Repo    `json:"aptRepos"`
	Blobs           []BlobRef     `json:"blobs"`
	Referenced      int           `json:"referenced"`
	ReferencedBytes int64         `json:"referencedBytes"`
	Parts           []Part        `json:"parts,omitempty"` // filled in the sidecar copy
}

// ExportParams control an export.
type ExportParams struct {
	Destination string
	Mode        string // "incremental" (default) or "full"
	SplitBytes  int64  // overrides destination/default when > 0
	Label       string
	// Profile exports a saved profile: its selection, destination and
	// part size apply unless overridden here, and it has its own chain.
	Profile string
	// Selection picks sources for an ad-hoc export; nil exports everything.
	Selection *Selection
}

// Sources names what a bundle carries, for listings on the import side.
type Sources struct {
	Repositories []string `json:"repositories"`
	Remotes      []string `json:"remotes"`
	AptRepos     []string `json:"aptRepos"`
	// Databases is set when the bundle carries scanner databases.
	Databases bool `json:"databases,omitempty"`
}

// ImportParams control an import.
type ImportParams struct {
	Destination string // configured destination name, or
	Path        string // a local directory with bundle files
	BundleID    string // which bundle; empty picks the next unimported one
	Force       bool   // apply even when the baseline bundle was not imported
}

// ImportReport summarises an import.
type ImportReport struct {
	BundleID     string `json:"bundleId"`
	Sequence     int    `json:"sequence"`
	Blobs        int    `json:"blobs"`
	BlobBytes    int64  `json:"blobBytes"`
	Repositories int    `json:"repositories"`
	RemoteCaches int    `json:"remoteCaches"`
	AptRepos     int    `json:"aptRepos"`
	Missing      int    `json:"missing"`
	// CreatedRemotes lists remotes this import added (offline).
	CreatedRemotes []string `json:"createdRemotes,omitempty"`
	// Databases counts scanner database files installed.
	Databases int `json:"databases,omitempty"`
	// Pruned counts mirror package files dropped because the newer
	// snapshot no longer lists them.
	Pruned        int      `json:"pruned,omitempty"`
	MissingSample []string `json:"missingSample,omitempty"`
	Warnings      []string `json:"warnings,omitempty"`
}

// Manager runs exports and imports.
type Manager struct {
	store        *Store
	blobs        storage.Storage
	repos        *repo.Service
	remotes      *remote.Manager
	apt          *apt.Service
	aptProxy     *apt.Proxy
	storageDir   string
	defaultSplit int64
	dbs          DatabaseProvider

	mu      sync.Mutex
	running bool
}

// New creates a Manager.
func New(store *Store, blobs storage.Storage, repos *repo.Service, remotes *remote.Manager, aptSvc *apt.Service, aptProxy *apt.Proxy, storageDir string, defaultSplit int64) *Manager {
	if defaultSplit <= 0 {
		defaultSplit = 2 << 30
	}
	return &Manager{store: store, blobs: blobs, repos: repos, remotes: remotes, apt: aptSvc, aptProxy: aptProxy, storageDir: storageDir, defaultSplit: defaultSplit}
}

// Store exposes the state store.
func (m *Manager) Store() *Store { return m.store }

// DefaultSplit returns the instance default part size.
func (m *Manager) DefaultSplit() int64 { return m.defaultSplit }

// DefaultDestination returns the built-in local destination used when none
// is configured.
func (m *Manager) DefaultDestination() Destination {
	return Destination{Name: "local", Type: "local", Path: filepath.Join(m.storageDir, "exports"), Description: "Default export directory on this server"}
}

func (m *Manager) destination(name string) (Destination, error) {
	if name == "" || name == "local" {
		if d, err := m.store.Destination(name); err == nil {
			return d, nil
		}
		return m.DefaultDestination(), nil
	}
	return m.store.Destination(name)
}

func (m *Manager) start(kind string, params map[string]interface{}) (*Job, func(), error) {
	m.mu.Lock()
	if m.running {
		m.mu.Unlock()
		return nil, nil, ErrJobRunning
	}
	unlock, ok, err := lockfile.TryLock(filepath.Join(m.storageDir, ".locks", "transfer-job.lock"))
	if err != nil || !ok {
		m.mu.Unlock()
		if err != nil {
			return nil, nil, err
		}
		return nil, nil, ErrJobRunning
	}
	m.running = true
	m.mu.Unlock()
	job := &Job{ID: fmt.Sprintf("%s-%d", kind, time.Now().UnixNano()), Kind: kind, Status: "running", StartedAt: time.Now().UTC(), Phase: "starting", Params: params}
	_ = m.store.SaveJob(*job)
	release := func() {
		unlock()
		m.mu.Lock()
		m.running = false
		m.mu.Unlock()
	}
	return job, release, nil
}

func (m *Manager) finish(job *Job, err error) {
	now := time.Now().UTC()
	job.FinishedAt = &now
	if err != nil {
		job.Status = "failed"
		job.Error = err.Error()
		job.Phase = "failed"
	} else {
		job.Status = "done"
		job.Phase = "done"
	}
	_ = m.store.SaveJob(*job)
}

// Export starts an export in the background and returns the job.
func (m *Manager) Export(p ExportParams) (*Job, error) {
	if p.Profile != "" {
		prof, err := m.store.Profile(p.Profile)
		if err != nil {
			return nil, err
		}
		sel := prof.Selection
		p.Selection = &sel
		if p.Destination == "" {
			p.Destination = prof.Destination
		}
		if p.SplitBytes <= 0 {
			p.SplitBytes = prof.SplitBytes
		}
	}
	if p.Selection == nil {
		p.Selection = Everything()
	}
	p.Selection.Normalise()
	if p.Selection.Empty() {
		return nil, fmt.Errorf("%w: nothing selected to export", ErrInvalid)
	}
	if err := m.checkSelection(p.Selection); err != nil {
		return nil, err
	}
	dest, err := m.destination(p.Destination)
	if err != nil {
		return nil, err
	}
	sink, err := dest.Sink()
	if err != nil {
		return nil, err
	}
	job, release, err := m.start("export", map[string]interface{}{"destination": dest.Name, "mode": p.Mode, "label": p.Label, "profile": p.Profile, "selection": p.Selection})
	if err != nil {
		return nil, err
	}
	// Snapshot for the caller before the goroutine can start mutating job.
	snapshot := *job
	go func() {
		defer release()
		bundle, err := m.runExport(context.Background(), job, dest, sink, p)
		if err == nil {
			job.Bundle = bundle
		}
		m.finish(job, err)
		if err != nil {
			log.Printf("export %s failed: %v", job.ID, err)
		} else {
			log.Printf("export %s wrote bundle %s (%d parts, %d blobs) to %s", job.ID, bundle.ID, len(bundle.Parts), bundle.Blobs, sink.Describe())
		}
	}()
	return &snapshot, nil
}

func (m *Manager) progress(job *Job, phase string, done, total int, bytes int64) {
	job.Phase, job.Done, job.Total, job.Bytes = phase, done, total, bytes
	_ = m.store.SaveJob(*job)
}

// checkSelection rejects names that do not exist, so a typo cannot
// silently produce an empty or partial bundle.
func (m *Manager) checkSelection(sel *Selection) error {
	var missing []string
	if len(sel.Repositories) > 0 && sel.Repositories[0] != "*" {
		have := map[string]bool{}
		list, err := m.repos.List("")
		if err != nil {
			return err
		}
		for _, meta := range list {
			have[meta.ID] = true
		}
		for _, id := range sel.Repositories {
			if !have[id] {
				missing = append(missing, "repository "+id)
			}
		}
	}
	if len(sel.Remotes) > 0 && sel.Remotes[0] != "*" {
		for _, name := range sel.Remotes {
			if m.remotes == nil {
				missing = append(missing, "remote "+name)
				continue
			}
			if _, err := m.remotes.Store().Get(name); err != nil {
				missing = append(missing, "remote "+name)
			}
		}
	}
	if len(sel.AptRepos) > 0 && sel.AptRepos[0] != "*" {
		for _, name := range sel.AptRepos {
			if m.apt == nil {
				missing = append(missing, "apt repository "+name)
				continue
			}
			if _, err := m.apt.Get(name); err != nil {
				missing = append(missing, "apt repository "+name)
			}
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%w: unknown sources: %s", ErrInvalid, strings.Join(missing, ", "))
	}
	return nil
}

// gather builds the manifest body and the referenced blob set.
func (m *Manager) gather(sel *Selection) (*Manifest, map[string]int64, error) {
	man := &Manifest{Version: ManifestVersion, Repositories: []RepoEntry{}, Remotes: []RemoteEntry{}, AptRepos: []apt.Repo{}}
	src := &Sources{Repositories: []string{}, Remotes: []string{}, AptRepos: []string{}}
	refs := map[string]int64{}
	if wantRepo := matcher(sel.Repositories); len(sel.Repositories) > 0 {
		list, err := m.repos.List("")
		if err != nil {
			return nil, nil, err
		}
		for _, meta := range list {
			if !wantRepo(meta.ID) {
				continue
			}
			mm, files, err := m.repos.Snapshot(meta.Type, meta.Namespace, meta.Name)
			if err != nil {
				return nil, nil, err
			}
			for _, f := range files {
				refs[f.Sha256] = f.Size
			}
			man.Repositories = append(man.Repositories, RepoEntry{Meta: *mm, Files: files})
			src.Repositories = append(src.Repositories, meta.ID)
		}
	}
	if wantRemote := matcher(sel.Remotes); len(sel.Remotes) > 0 && m.remotes != nil {
		byName := map[string]*RemoteEntry{}
		order := []string{}
		for _, cfg := range m.remotes.Store().List() {
			if !wantRemote(cfg.Name) {
				continue
			}
			e := &RemoteEntry{Name: cfg.Name, Type: cfg.Kind(), URL: cfg.URL, Description: cfg.Description}
			if cfg.Mirror != nil {
				mirror := *cfg.Mirror
				e.Mirror = &mirror
			}
			byName[cfg.Name] = e
			order = append(order, cfg.Name)
		}
		for _, hit := range m.remotes.Cached() {
			e := byName[hit.Remote.Name]
			if e == nil {
				continue
			}
			files, err := hit.Cache.Files(hit.Meta.Type, hit.Meta.Namespace, hit.Meta.Name)
			if err != nil {
				return nil, nil, err
			}
			for _, f := range files {
				refs[f.Sha256] = f.Size
			}
			e.Repositories = append(e.Repositories, RepoEntry{Meta: *hit.Meta, Files: files})
		}
		if m.aptProxy != nil {
			for _, name := range order {
				e := byName[name]
				if e.Type != remote.TypeAPT {
					continue
				}
				files, err := m.aptProxy.ExportCache(name)
				if err != nil {
					return nil, nil, err
				}
				for _, f := range files {
					refs[f.Meta.Hash] = f.Meta.Size
				}
				e.AptFiles = files
			}
		}
		for _, name := range order {
			e := byName[name]
			// Explicitly chosen remotes travel even when empty so the
			// importing side learns about them; "*" skips empty ones.
			if len(e.Repositories) > 0 || len(e.AptFiles) > 0 || sel.Remotes[0] != "*" {
				man.Remotes = append(man.Remotes, *e)
				src.Remotes = append(src.Remotes, name)
			}
		}
	}
	if wantApt := matcher(sel.AptRepos); len(sel.AptRepos) > 0 && m.apt != nil {
		list, err := m.apt.List()
		if err != nil {
			return nil, nil, err
		}
		for _, s := range list {
			if !wantApt(s.Name) {
				continue
			}
			r, err := m.apt.Get(s.Name)
			if err != nil {
				return nil, nil, err
			}
			for _, pkg := range r.Packages {
				refs[pkg.SHA256] = pkg.Size
			}
			man.AptRepos = append(man.AptRepos, *r)
			src.AptRepos = append(src.AptRepos, s.Name)
		}
	}
	if sel.Databases && m.dbs != nil {
		files, err := m.dbs.ExportFiles(context.Background())
		if err != nil {
			return nil, nil, fmt.Errorf("scanner databases: %w", err)
		}
		names := make([]string, 0, len(files))
		for rel := range files {
			names = append(names, rel)
		}
		sort.Strings(names)
		for _, rel := range names {
			f, err := os.Open(files[rel])
			if err != nil {
				return nil, nil, fmt.Errorf("scanner databases: %w", err)
			}
			hash, size, err := m.blobs.StoreReader(context.Background(), f)
			f.Close()
			if err != nil {
				return nil, nil, fmt.Errorf("scanner databases: %w", err)
			}
			refs[hash] = size
			man.Databases = append(man.Databases, ExtraFile{Path: rel, Hash: hash, Size: size})
		}
		src.Databases = len(man.Databases) > 0
	}
	man.Sources = src
	man.Referenced = len(refs)
	for _, size := range refs {
		man.ReferencedBytes += size
	}
	return man, refs, nil
}

// deltaKey picks the incremental chain for an export.
func deltaKey(p ExportParams) string {
	if p.Profile != "" {
		return ProfileDeltaKey(p.Profile)
	}
	return p.Selection.Key()
}

// bundleKey maps bundles written before chains existed to the "all" chain.
func bundleKey(b Bundle) string {
	if b.DeltaKey == "" {
		return DeltaAll
	}
	return b.DeltaKey
}

func (m *Manager) runExport(ctx context.Context, job *Job, dest Destination, sink Sink, p ExportParams) (*Bundle, error) {
	m.progress(job, "scanning sources", 0, 0, 0)
	man, refs, err := m.gather(p.Selection)
	if err != nil {
		return nil, err
	}
	key := deltaKey(p)
	exported, err := m.store.Delta(key)
	if err != nil {
		return nil, err
	}
	var all, prev []Bundle
	m.store.read(func(st *state) { all = append([]Bundle{}, st.Exports...) })
	for _, b := range all {
		if bundleKey(b) == key {
			prev = append(prev, b)
		}
	}
	sort.Slice(prev, func(i, j int) bool { return prev[i].Sequence < prev[j].Sequence })
	mode := p.Mode
	if mode == "" {
		mode = "incremental"
	}
	if mode == "incremental" && len(prev) == 0 {
		mode = "full"
	}
	var include []BlobRef
	for h, size := range refs {
		if mode == "incremental" {
			if _, done := exported[h]; done {
				continue
			}
		}
		include = append(include, BlobRef{Hash: h, Size: size})
	}
	sort.Slice(include, func(i, j int) bool { return include[i].Hash < include[j].Hash })
	seq := len(all) + 1
	man.ID = fmt.Sprintf("bundle-%s-%04d", time.Now().UTC().Format("20060102-150405"), seq)
	man.Sequence = seq
	man.Mode = mode
	if mode == "incremental" {
		man.BaselineID = prev[len(prev)-1].ID
	}
	man.Label = p.Label
	man.Profile = p.Profile
	man.DeltaKey = key
	if !p.Selection.IsEverything() {
		man.Selection = p.Selection
	}
	man.CreatedAt = time.Now().UTC()
	man.SourceInstance = m.store.InstanceID()
	man.Blobs = include

	split := p.SplitBytes
	if split <= 0 {
		split = dest.SplitBytes
	}
	if split <= 0 {
		split = m.defaultSplit
	}
	sw := newSplitWriter(ctx, sink, man.ID, split)
	sw.onNew = func(n int) { job.Parts = n }
	tw := tar.NewWriter(sw)
	manBytes, err := json.MarshalIndent(man, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := tw.WriteHeader(&tar.Header{Name: "manifest.json", Mode: 0o644, Size: int64(len(manBytes)), ModTime: man.CreatedAt}); err != nil {
		return nil, err
	}
	if _, err := tw.Write(manBytes); err != nil {
		return nil, err
	}
	var written int64
	total := len(include)
	for i, b := range include {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		rc, err := m.blobs.Open(ctx, b.Hash)
		if err != nil {
			return nil, fmt.Errorf("blob %s: %w", b.Hash[:12], err)
		}
		size, err := rc.Seek(0, io.SeekEnd)
		if err == nil {
			_, err = rc.Seek(0, io.SeekStart)
		}
		if err != nil {
			rc.Close()
			return nil, err
		}
		if err := tw.WriteHeader(&tar.Header{Name: "blobs/" + b.Hash, Mode: 0o644, Size: size, ModTime: man.CreatedAt}); err != nil {
			rc.Close()
			return nil, err
		}
		n, err := io.Copy(tw, rc)
		rc.Close()
		if err != nil {
			return nil, fmt.Errorf("blob %s: %w", b.Hash[:12], err)
		}
		written += n
		if i%25 == 0 || i == total-1 {
			m.progress(job, "writing blobs", i+1, total, written)
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	parts, err := sw.Close()
	if err != nil {
		return nil, err
	}
	m.progress(job, "writing manifest", total, total, written)
	man.Parts = parts
	side, _ := json.MarshalIndent(man, "", "  ")
	if err := writeSinkFile(ctx, sink, man.ID+".manifest.json", side); err != nil {
		return nil, err
	}
	var sums strings.Builder
	for _, p := range parts {
		fmt.Fprintf(&sums, "%s  %s\n", p.SHA256, p.Name)
	}
	if err := writeSinkFile(ctx, sink, man.ID+".sha256", []byte(sums.String())); err != nil {
		return nil, err
	}
	// A small summary lets importers list bundles without parsing the full
	// manifest, which runs to hundreds of MB for a distribution mirror.
	summary := *man
	summary.Repositories, summary.Remotes, summary.AptRepos, summary.Blobs = nil, nil, nil, nil
	sumBytes, _ := json.MarshalIndent(summary, "", "  ")
	if err := writeSinkFile(ctx, sink, man.ID+".summary.json", sumBytes); err != nil {
		return nil, err
	}

	bundle := Bundle{
		ID: man.ID, Sequence: seq, Mode: mode, BaselineID: man.BaselineID, Label: p.Label, Destination: dest.Name,
		CreatedAt: man.CreatedAt, Parts: parts, Blobs: len(include), BlobBytes: written,
		Repositories: len(man.Repositories), AptRepos: len(man.AptRepos), SourceInstance: man.SourceInstance,
		Profile: p.Profile, Selection: man.Selection, DeltaKey: key,
	}
	for _, r := range man.Remotes {
		bundle.RemoteCaches += len(r.Repositories)
	}
	if mode == "full" {
		exported = map[string]string{}
	}
	for h := range refs {
		if _, ok := exported[h]; !ok {
			exported[h] = man.ID
		}
	}
	if err := m.store.writeDelta(key, exported); err != nil {
		return nil, err
	}
	err = m.store.write(func(st *state) error {
		st.Exports = append(st.Exports, bundle)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &bundle, nil
}

func writeSinkFile(ctx context.Context, sink Sink, name string, data []byte) error {
	w, err := sink.Create(ctx, name)
	if err != nil {
		return err
	}
	if _, err := w.Write(data); err != nil {
		w.Close()
		return err
	}
	return w.Close()
}

// Available lists bundles found at a destination with whether each was imported.
type Available struct {
	Manifest
	Imported bool `json:"imported"`
}

// ListBundles reads manifest sidecars from a sink.
func (m *Manager) ListBundles(ctx context.Context, p ImportParams) ([]Available, error) {
	sink, _, err := m.importSink(p)
	if err != nil {
		return nil, err
	}
	names, err := sink.List(ctx)
	if err != nil {
		return nil, err
	}
	imported := map[string]bool{}
	for _, r := range m.store.Imports() {
		imported[r.BundleID] = true
	}
	have := map[string]bool{}
	for _, n := range names {
		have[n] = true
	}
	var out []Available
	for _, n := range names {
		if !strings.HasSuffix(n, ".manifest.json") {
			continue
		}
		if sn := strings.TrimSuffix(n, ".manifest.json") + ".summary.json"; have[sn] {
			n = sn
		}
		rc, err := sink.Open(ctx, n)
		if err != nil {
			continue
		}
		var man Manifest
		err = json.NewDecoder(io.LimitReader(rc, 512<<20)).Decode(&man)
		rc.Close()
		if err != nil || man.ID == "" {
			continue
		}
		// Keep listings light.
		man.Repositories, man.Remotes, man.AptRepos, man.Blobs = nil, nil, nil, nil
		out = append(out, Available{Manifest: man, Imported: imported[man.ID]})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Sequence < out[j].Sequence })
	return out, nil
}

func (m *Manager) importSink(p ImportParams) (Sink, string, error) {
	if p.Path != "" {
		s, err := NewLocalSink(p.Path)
		return s, "path:" + p.Path, err
	}
	dest, err := m.destination(p.Destination)
	if err != nil {
		return nil, "", err
	}
	s, err := dest.Sink()
	return s, "destination:" + dest.Name, err
}

// Import starts an import in the background.
func (m *Manager) Import(p ImportParams) (*Job, error) {
	sink, source, err := m.importSink(p)
	if err != nil {
		return nil, err
	}
	job, release, err := m.start("import", map[string]interface{}{"source": source, "bundleId": p.BundleID, "force": p.Force})
	if err != nil {
		return nil, err
	}
	// Snapshot for the caller before the goroutine can start mutating job.
	snapshot := *job
	go func() {
		defer release()
		rep, err := m.runImport(context.Background(), job, sink, source, p)
		if err == nil {
			job.Import = rep
		}
		m.finish(job, err)
		if err != nil {
			log.Printf("import %s failed: %v", job.ID, err)
		} else {
			log.Printf("import %s applied bundle %s (%d blobs, %d missing)", job.ID, rep.BundleID, rep.Blobs, rep.Missing)
		}
	}()
	return &snapshot, nil
}

func (m *Manager) runImport(ctx context.Context, job *Job, sink Sink, source string, p ImportParams) (*ImportReport, error) {
	m.progress(job, "reading manifest", 0, 0, 0)
	id := p.BundleID
	if id == "" {
		avail, err := m.ListBundles(ctx, p)
		if err != nil {
			return nil, err
		}
		for _, a := range avail {
			if !a.Imported {
				id = a.ID
				break
			}
		}
		if id == "" {
			return nil, errors.New("no unimported bundle found at the source")
		}
	}
	rc, err := sink.Open(ctx, id+".manifest.json")
	if err != nil {
		return nil, fmt.Errorf("manifest for %s: %w", id, err)
	}
	var man Manifest
	err = json.NewDecoder(io.LimitReader(rc, 512<<20)).Decode(&man)
	rc.Close()
	if err != nil {
		return nil, fmt.Errorf("manifest for %s: %w", id, err)
	}
	if man.Version != ManifestVersion {
		return nil, fmt.Errorf("bundle %s has manifest version %d, this server supports %d", id, man.Version, ManifestVersion)
	}
	imported := map[string]bool{}
	for _, r := range m.store.Imports() {
		imported[r.BundleID] = true
	}
	rep := &ImportReport{BundleID: man.ID, Sequence: man.Sequence}
	if imported[man.ID] {
		rep.Warnings = append(rep.Warnings, "bundle was imported before; applying again")
	}
	if man.BaselineID != "" && !imported[man.BaselineID] {
		if !p.Force {
			return nil, fmt.Errorf("bundle %s is incremental on top of %s, which has not been imported here; import that first or force", man.ID, man.BaselineID)
		}
		rep.Warnings = append(rep.Warnings, "baseline "+man.BaselineID+" was not imported here; files whose blobs are missing will fail to download")
	}
	// Parts come from the checksum file.
	parts, err := m.readSums(ctx, sink, man.ID)
	if err != nil {
		return nil, err
	}
	if len(parts) == 0 {
		parts = man.Parts
	}
	if len(parts) == 0 {
		return nil, fmt.Errorf("bundle %s has no parts", man.ID)
	}
	stream, err := openParts(ctx, sink, parts)
	if err != nil {
		return nil, err
	}
	defer stream.Close()
	tr := tar.NewReader(stream)
	total := len(man.Blobs)
	var bytes int64
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("reading bundle: %w", err)
		}
		switch {
		case hdr.Name == "manifest.json":
			var inner Manifest
			if err := json.NewDecoder(tr).Decode(&inner); err != nil {
				return nil, fmt.Errorf("inner manifest: %w", err)
			}
			if inner.ID != man.ID {
				return nil, fmt.Errorf("bundle parts belong to %s, not %s", inner.ID, man.ID)
			}
		case strings.HasPrefix(hdr.Name, "blobs/"):
			want := strings.TrimPrefix(hdr.Name, "blobs/")
			got, n, err := m.blobs.StoreReader(ctx, tr)
			if err != nil {
				return nil, fmt.Errorf("storing blob %s: %w", want[:12], err)
			}
			if got != want {
				return nil, fmt.Errorf("blob %s is corrupt (hashes to %s)", want[:12], got[:12])
			}
			rep.Blobs++
			bytes += n
			if rep.Blobs%25 == 0 || rep.Blobs == total {
				m.progress(job, "storing blobs", rep.Blobs, total, bytes)
			}
		default:
			// unknown entries are ignored for forward compatibility
			io.Copy(io.Discard, tr)
		}
	}
	rep.BlobBytes = bytes

	m.progress(job, "applying metadata", 0, 0, bytes)
	refs := map[string]bool{}
	for _, e := range man.Repositories {
		if err := m.repos.Import(ctx, &e.Meta, e.Files); err != nil {
			return nil, fmt.Errorf("repository %s: %w", e.Meta.ID, err)
		}
		for _, f := range e.Files {
			refs[f.Sha256] = true
		}
		rep.Repositories++
	}
	if m.remotes != nil {
		for _, r := range man.Remotes {
			cfg, err := m.remotes.Store().Get(r.Name)
			if err != nil {
				cfg = remote.Config{Name: r.Name, Type: r.Type, URL: r.URL, Description: r.Description, Enabled: true, Offline: true, Mirror: r.Mirror}
				if cfg, err = m.remotes.Store().Create(cfg); err != nil {
					return nil, fmt.Errorf("remote %s: %w", r.Name, err)
				}
				rep.CreatedRemotes = append(rep.CreatedRemotes, r.Name)
			} else if cfg.Offline && r.Mirror != nil {
				// Keep an imported mirror's suite list in step with its source.
				cfg.Mirror = r.Mirror
				if cfg, err = m.remotes.Store().Update(cfg.Name, cfg); err != nil {
					return nil, fmt.Errorf("remote %s: %w", r.Name, err)
				}
			}
			for _, e := range r.Repositories {
				cache, err := m.remotes.Cache(cfg.Name)
				if err != nil {
					return nil, err
				}
				if err := cache.Import(ctx, &e.Meta, e.Files); err != nil {
					return nil, fmt.Errorf("cached %s: %w", e.Meta.ID, err)
				}
				for _, f := range e.Files {
					refs[f.Sha256] = true
				}
				rep.RemoteCaches++
			}
			if len(r.AptFiles) > 0 && m.aptProxy != nil {
				if r.Mirror != nil && cfg.Offline {
					// A mirror bundle lists the whole snapshot (only the blobs
					// are incremental), so it replaces what was there.
					pruned, err := m.aptProxy.ReplaceCache(cfg.Name, r.AptFiles)
					if err != nil {
						return nil, err
					}
					rep.Pruned += pruned
				} else if err := m.aptProxy.ImportCache(cfg.Name, r.AptFiles); err != nil {
					return nil, err
				}
				for _, f := range r.AptFiles {
					refs[f.Meta.Hash] = true
				}
			}
		}
	}
	if m.apt != nil {
		for i := range man.AptRepos {
			r := man.AptRepos[i]
			if err := m.apt.Import(&r); err != nil {
				return nil, fmt.Errorf("apt repository %s: %w", r.Name, err)
			}
			for _, pkg := range r.Packages {
				refs[pkg.SHA256] = true
			}
			rep.AptRepos++
		}
	}
	if len(man.Databases) > 0 && m.dbs != nil {
		m.progress(job, "installing scanner databases", 0, len(man.Databases), bytes)
		err := m.dbs.ImportFiles(ctx, man.Databases, func(hash string) (io.ReadCloser, error) { return m.blobs.Open(ctx, hash) })
		if err != nil {
			return nil, fmt.Errorf("scanner databases: %w", err)
		}
		rep.Databases = len(man.Databases)
	}
	m.progress(job, "verifying blobs", 0, len(refs), bytes)
	for h := range refs {
		ok, err := m.blobs.Exists(ctx, h)
		if err != nil {
			return nil, err
		}
		if !ok {
			rep.Missing++
			if len(rep.MissingSample) < 20 {
				rep.MissingSample = append(rep.MissingSample, h)
			}
		}
	}
	if rep.Missing > 0 {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("%d referenced blobs are not present; import the earlier bundles from this source", rep.Missing))
	}
	err = m.store.write(func(st *state) error {
		st.Imports = append(st.Imports, ImportRecord{BundleID: man.ID, Sequence: man.Sequence, Source: source, ImportedAt: time.Now().UTC(), Blobs: rep.Blobs, Repositories: rep.Repositories + rep.RemoteCaches + rep.AptRepos, Missing: rep.Missing})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return rep, nil
}

func (m *Manager) readSums(ctx context.Context, sink Sink, id string) ([]Part, error) {
	rc, err := sink.Open(ctx, id+".sha256")
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, 1<<20))
	if err != nil {
		return nil, err
	}
	var parts []Part
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 {
			parts = append(parts, Part{SHA256: fields[0], Name: fields[1]})
		}
	}
	sort.Slice(parts, func(i, j int) bool { return parts[i].Name < parts[j].Name })
	return parts, nil
}

// ensureDir is used by callers wanting the default export directory to exist.
func ensureDir(dir string) error { return os.MkdirAll(dir, 0o755) }
