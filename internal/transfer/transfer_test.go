package transfer

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"ladon/internal/apt"
	"ladon/internal/remote"
	"ladon/internal/repo"
	"ladon/internal/storage/cas"
)

// instance is one Ladon installation reduced to what transfers touch.
type instance struct {
	mgr   *Manager
	blobs *cas.CASStorage
	rs    *remote.Store
	proxy *apt.Proxy
	dir   string
}

func newInstance(t *testing.T) *instance {
	t.Helper()
	dir := t.TempDir()
	blobs, err := cas.New(filepath.Join(dir, "cas"))
	if err != nil {
		t.Fatal(err)
	}
	rs, err := remote.NewStore(filepath.Join(dir, "remotes-config"))
	if err != nil {
		t.Fatal(err)
	}
	cacheRoot := filepath.Join(dir, "remotes")
	remotes := remote.New(rs, blobs, cacheRoot, 1<<20)
	proxy := apt.NewProxy(rs, cacheRoot, blobs)
	repos, err := repo.New(filepath.Join(dir, "repos"), blobs, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	st, err := NewStore(filepath.Join(dir, "transfer"))
	if err != nil {
		t.Fatal(err)
	}
	return &instance{mgr: New(st, blobs, repos, remotes, nil, proxy, dir, 1<<20), blobs: blobs, rs: rs, proxy: proxy, dir: dir}
}

// put stores content as a cached file of an APT remote.
func (in *instance) put(t *testing.T, remoteName, rel, content string) {
	t.Helper()
	h, err := in.blobs.Store(context.Background(), []byte(content))
	if err != nil {
		t.Fatal(err)
	}
	if err := in.proxy.ImportCache(remoteName, []apt.CachedFile{{Path: rel, Meta: apt.CacheMeta{Hash: h, Size: int64(len(content)), FetchedAt: time.Now()}}}); err != nil {
		t.Fatal(err)
	}
}

func (in *instance) paths(t *testing.T, remoteName string) []string {
	t.Helper()
	files, err := in.proxy.ExportCache(remoteName)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range files {
		out = append(out, f.Path)
	}
	sort.Strings(out)
	return out
}

func wait(t *testing.T, in *instance, job *Job) Job {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if j, ok := in.mgr.Store().Job(job.ID); ok && j.Status != "running" {
			if j.Status != "done" {
				t.Fatalf("%s %s: %s", j.Kind, j.Status, j.Error)
			}
			// The job lock is released just after the final save.
			for i := 0; i < 100; i++ {
				in.mgr.mu.Lock()
				running := in.mgr.running
				in.mgr.mu.Unlock()
				if !running {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			return j
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("job did not finish")
	return Job{}
}

func readManifest(t *testing.T, dir, id string) Manifest {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, id+".manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestSelectiveMirrorExportImport(t *testing.T) {
	src := newInstance(t)
	mirror := &remote.APTMirror{Suites: []string{"noble", "noble-updates"}, Architectures: []string{"amd64"}, KeepKernels: 2}
	if _, err := src.rs.Create(remote.Config{Name: "ubuntu", Type: remote.TypeAPT, URL: "http://archive.ubuntu.com/ubuntu", Enabled: true, Token: "secret", Mirror: mirror}); err != nil {
		t.Fatal(err)
	}
	if _, err := src.rs.Create(remote.Config{Name: "nvidia", Type: remote.TypeAPT, URL: "https://developer.download.nvidia.com/compute/cuda/repos/ubuntu2404/x86_64", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	src.put(t, "ubuntu", "dists/noble/InRelease", "release v1")
	src.put(t, "ubuntu", "dists/noble/main/binary-amd64/Packages.gz", "index v1")
	src.put(t, "ubuntu", "pool/main/a/a/a_1_amd64.deb", "package a1")
	src.put(t, "ubuntu", "pool/main/b/b/b_1_amd64.deb", "package b1")
	src.put(t, "nvidia", "cuda_12_amd64.deb", "cuda package")

	out := t.TempDir()
	if _, err := src.mgr.Store().PutDestination(Destination{Name: "airgap", Type: "local", Path: out}, true); err != nil {
		t.Fatal(err)
	}

	// Unknown names are rejected rather than producing an empty bundle.
	if _, err := src.mgr.Export(ExportParams{Destination: "airgap", Selection: &Selection{Remotes: []string{"ubunt"}}}); err == nil || !strings.Contains(err.Error(), "remote ubunt") {
		t.Fatalf("typo should fail, got %v", err)
	}
	if _, err := src.mgr.Store().PutProfile(Profile{Name: "ubuntu", Destination: "airgap", Selection: Selection{Remotes: []string{"ubuntu"}}}, true); err != nil {
		t.Fatal(err)
	}

	// 1. Full export of the profile: only the ubuntu mirror travels.
	job, err := src.mgr.Export(ExportParams{Profile: "ubuntu"})
	if err != nil {
		t.Fatal(err)
	}
	j := wait(t, src, job)
	b1 := j.Bundle
	if b1.Mode != "full" || b1.Blobs != 4 || b1.Profile != "ubuntu" || b1.DeltaKey != "profile-ubuntu" {
		t.Fatalf("first bundle: %+v", b1)
	}
	man := readManifest(t, out, b1.ID)
	if len(man.Remotes) != 1 || man.Remotes[0].Name != "ubuntu" || man.Remotes[0].Mirror == nil || len(man.Remotes[0].Mirror.Suites) != 2 {
		t.Fatalf("manifest remotes: %+v", man.Remotes)
	}
	if raw, _ := os.ReadFile(filepath.Join(out, b1.ID+".manifest.json")); strings.Contains(string(raw), "secret") {
		t.Fatal("upstream token leaked into the manifest")
	}
	if _, err := os.Stat(filepath.Join(out, b1.ID+".summary.json")); err != nil {
		t.Fatal("summary sidecar missing")
	}

	// 2. An ad-hoc everything export has its own chain: it is full and
	// carries nvidia too, and does not disturb the profile's chain.
	job, err = src.mgr.Export(ExportParams{Destination: "airgap"})
	if err != nil {
		t.Fatal(err)
	}
	if b := wait(t, src, job).Bundle; b.Mode != "full" || b.Blobs != 5 || b.DeltaKey != DeltaAll {
		t.Fatalf("everything bundle: %+v", b)
	}

	// 3. Upstream moves on: a new snapshot drops b, adds c, changes the index.
	src.put(t, "ubuntu", "dists/noble/InRelease", "release v2")
	src.put(t, "ubuntu", "dists/noble/main/binary-amd64/Packages.gz", "index v2")
	src.put(t, "ubuntu", "pool/main/c/c/c_1_amd64.deb", "package c1")
	if err := os.Remove(filepath.Join(src.dir, "remotes", "ubuntu", "apt", "pool/main/b/b/b_1_amd64.deb.meta.json")); err != nil {
		t.Fatal(err)
	}
	job, err = src.mgr.Export(ExportParams{Profile: "ubuntu"})
	if err != nil {
		t.Fatal(err)
	}
	b2 := wait(t, src, job).Bundle
	if b2.Mode != "incremental" || b2.BaselineID != b1.ID || b2.Blobs != 3 {
		t.Fatalf("incremental bundle should carry 3 new blobs on top of %s: %+v", b1.ID, b2)
	}

	// Listing on the import side shows the profile and selection.
	dst := newInstance(t)
	if _, err := dst.mgr.Store().PutDestination(Destination{Name: "bucket", Type: "local", Path: out}, true); err != nil {
		t.Fatal(err)
	}
	avail, err := dst.mgr.ListBundles(context.Background(), ImportParams{Destination: "bucket"})
	if err != nil || len(avail) != 3 {
		t.Fatalf("bundles: %d %v", len(avail), err)
	}
	if avail[0].Profile != "ubuntu" || avail[0].Selection == nil || avail[0].Sources == nil || len(avail[0].Sources.Remotes) != 1 {
		t.Fatalf("listing: %+v", avail[0].Manifest)
	}

	// The incremental cannot go first.
	if job, err = dst.mgr.Import(ImportParams{Destination: "bucket", BundleID: b2.ID}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		jj, _ := dst.mgr.Store().Job(job.ID)
		if jj.Status == "failed" && strings.Contains(jj.Error, "has not been imported here") {
			break
		}
		if jj.Status == "done" || time.Now().After(deadline) {
			t.Fatalf("incremental without baseline: %+v", jj)
		}
		time.Sleep(20 * time.Millisecond)
	}
	for i := 0; i < 100; i++ {
		dst.mgr.mu.Lock()
		running := dst.mgr.running
		dst.mgr.mu.Unlock()
		if !running {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Import the chain in order.
	for _, id := range []string{b1.ID, b2.ID} {
		job, err := dst.mgr.Import(ImportParams{Destination: "bucket", BundleID: id})
		if err != nil {
			t.Fatal(err)
		}
		rep := wait(t, dst, job).Import
		if rep.Missing != 0 {
			t.Fatalf("import %s missing %d blobs", id, rep.Missing)
		}
		if id == b2.ID && rep.Pruned != 1 {
			t.Fatalf("the dropped package should be pruned, got %d", rep.Pruned)
		}
	}
	cfg, err := dst.rs.Get("ubuntu")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Offline || cfg.Mirror == nil || len(cfg.Mirror.Suites) != 2 || cfg.Token != "" {
		t.Fatalf("imported remote should be an offline mirror without credentials: %+v", cfg)
	}
	if _, err := dst.rs.Get("nvidia"); err == nil {
		t.Fatal("nvidia was not selected and must not appear")
	}
	got := strings.Join(dst.paths(t, "ubuntu"), " ")
	want := "dists/noble/InRelease dists/noble/main/binary-amd64/Packages.gz pool/main/a/a/a_1_amd64.deb pool/main/c/c/c_1_amd64.deb"
	if got != want {
		t.Fatalf("imported snapshot:\n got %s\nwant %s", got, want)
	}
	files, _ := dst.proxy.ExportCache("ubuntu")
	for _, f := range files {
		if f.Path == "dists/noble/InRelease" {
			rc, err := dst.blobs.Open(context.Background(), f.Meta.Hash)
			if err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 32)
			n, _ := rc.Read(buf)
			rc.Close()
			if string(buf[:n]) != "release v2" {
				t.Fatalf("InRelease = %q, want the second snapshot", buf[:n])
			}
		}
	}

	// Resetting the profile's chain makes its next export full again,
	// leaving the everything chain alone.
	if err := src.mgr.Store().ResetDelta(ProfileDeltaKey("ubuntu")); err != nil {
		t.Fatal(err)
	}
	job, err = src.mgr.Export(ExportParams{Profile: "ubuntu", Mode: "full"})
	if err != nil {
		t.Fatal(err)
	}
	if b := wait(t, src, job).Bundle; b.Mode != "full" || b.Blobs != 4 {
		t.Fatalf("after reset: %+v", b)
	}
	if all, _ := src.mgr.Store().Delta(DeltaAll); len(all) != 5 {
		t.Fatalf("everything chain should be untouched, has %d", len(all))
	}
}

func TestLegacyDeltaMigrates(t *testing.T) {
	dir := t.TempDir()
	legacy := `{"exported":{"aaa":"bundle-1","bbb":"bundle-1"},"exports":[{"id":"bundle-1","sequence":1,"mode":"full"}]}`
	if err := os.WriteFile(filepath.Join(dir, "transfer.json"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	d, err := st.Delta(DeltaAll)
	if err != nil || len(d) != 2 {
		t.Fatalf("migrated delta: %v %v", d, err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "transfer.json"))
	if strings.Contains(string(raw), `"aaa"`) {
		t.Fatal("transfer.json still holds the delta set")
	}
	if bundleKey(st.Exports()[0]) != DeltaAll {
		t.Fatal("pre-chain bundles belong to the everything chain")
	}
}

func TestSelectionKey(t *testing.T) {
	a := &Selection{Remotes: []string{"ubuntu-security", "ubuntu", "ubuntu"}}
	b := &Selection{Remotes: []string{"ubuntu", "ubuntu-security"}}
	a.Normalise()
	b.Normalise()
	if a.Key() != b.Key() || !strings.HasPrefix(a.Key(), "sel-") {
		t.Fatalf("same selection must continue the same chain: %s %s", a.Key(), b.Key())
	}
	if c := (&Selection{Remotes: []string{"ubuntu"}}); c.Key() == a.Key() {
		t.Fatal("different selections need different chains")
	}
	e := Everything()
	if e.Key() != DeltaAll {
		t.Fatal("everything uses the legacy chain")
	}
}

// fakeDBs stands in for the vulnerability gate's scanner databases.
type fakeDBs struct {
	dir       string
	installed map[string]string
}

func (f *fakeDBs) ExportFiles(context.Context) (map[string]string, error) {
	out := map[string]string{}
	entries, _ := os.ReadDir(f.dir)
	for _, e := range entries {
		out["grype/db/"+e.Name()] = filepath.Join(f.dir, e.Name())
	}
	return out, nil
}

func (f *fakeDBs) ImportFiles(_ context.Context, files []ExtraFile, open func(string) (io.ReadCloser, error)) error {
	for _, file := range files {
		rc, err := open(file.Hash)
		if err != nil {
			return err
		}
		data, _ := io.ReadAll(rc)
		rc.Close()
		f.installed[file.Path] = string(data)
	}
	return nil
}

func TestScannerDatabasesTravelInBundles(t *testing.T) {
	src, dst := newInstance(t), newInstance(t)
	dbDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dbDir, "vulnerability.db"), []byte("database v1"), 0o600); err != nil {
		t.Fatal(err)
	}
	src.mgr.SetDatabases(&fakeDBs{dir: dbDir})
	got := &fakeDBs{installed: map[string]string{}}
	dst.mgr.SetDatabases(got)
	out := t.TempDir()
	for _, in := range []*instance{src, dst} {
		if _, err := in.mgr.Store().PutDestination(Destination{Name: "bucket", Type: "local", Path: out}, true); err != nil {
			t.Fatal(err)
		}
	}
	// A profile may carry nothing but the databases.
	if _, err := src.mgr.Store().PutProfile(Profile{Name: "dbs", Destination: "bucket", Selection: Selection{Databases: true}}, true); err != nil {
		t.Fatal(err)
	}
	export := func() *Bundle {
		job, err := src.mgr.Export(ExportParams{Profile: "dbs"})
		if err != nil {
			t.Fatal(err)
		}
		return wait(t, src, job).Bundle
	}
	b1 := export()
	if b1.Blobs != 1 {
		t.Fatalf("first bundle carries the database: %+v", b1)
	}
	// Unchanged databases are not sent again; a new build is.
	if b := export(); b.Blobs != 0 {
		t.Fatalf("unchanged database resent: %+v", b)
	}
	os.WriteFile(filepath.Join(dbDir, "vulnerability.db"), []byte("database v2"), 0o600)
	b3 := export()
	if b3.Blobs != 1 {
		t.Fatalf("new database build should travel: %+v", b3)
	}
	avail, err := dst.mgr.ListBundles(context.Background(), ImportParams{Destination: "bucket"})
	if err != nil || len(avail) != 3 || avail[0].Sources == nil || !avail[0].Sources.Databases {
		t.Fatalf("listing should say the bundle carries databases: %+v %v", avail, err)
	}
	for range avail {
		job, err := dst.mgr.Import(ImportParams{Destination: "bucket"})
		if err != nil {
			t.Fatal(err)
		}
		if rep := wait(t, dst, job).Import; rep.Missing != 0 || rep.Databases != 1 {
			t.Fatalf("import: %+v", rep)
		}
	}
	if got.installed["grype/db/vulnerability.db"] != "database v2" {
		t.Fatalf("the newest database should be installed: %v", got.installed)
	}
}
