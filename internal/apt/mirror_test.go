package apt

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"ladon/internal/remote"
	"ladon/internal/storage/cas"
)

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0},
		{"1.0", "1.1", -1},
		{"1.10", "1.9", 1},
		{"1:1.0", "2.0", 1},
		{"1.0~rc1", "1.0", -1},
		{"1.0", "1.0+b1", -1},
		{"2.39-0ubuntu8.3", "2.39-0ubuntu8.10", -1},
		{"5.15.0-91.101", "5.15.0-100.110", -1},
		{"1.0-1", "1.0-1ubuntu1", -1},
		{"1.0a", "1.0", 1},
	}
	for _, c := range cases {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := CompareVersions(c.b, c.a); got != -c.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d (reversed)", c.b, c.a, got, -c.want)
		}
	}
}

func TestRetention(t *testing.T) {
	in := []pkgEntry{
		{Package: "linux-image-6.8.0-40-generic", Version: "6.8.0-40.40", Filename: "a"},
		{Package: "linux-image-6.8.0-45-generic", Version: "6.8.0-45.45", Filename: "b"},
		{Package: "linux-modules-nvidia-550-6.8.0-47-generic", Version: "6.8.0-47.47", Filename: "c"},
		{Package: "linux-image-5.15.0-91-generic", Version: "5.15.0-91.101", Filename: "d"},
		{Package: "hello", Version: "1.0", Architecture: "amd64", Filename: "e"},
		{Package: "hello", Version: "1.2", Architecture: "amd64", Filename: "f"},
		{Package: "hello", Version: "1.1", Architecture: "amd64", Filename: "g"},
		{Package: "linux-firmware", Version: "20240318", Filename: "h"},
	}
	out, excluded := applyRetention(in, 2, 2)
	var names []string
	for _, e := range out {
		names = append(names, e.Filename)
	}
	sort.Strings(names)
	// 6.8 stream keeps 45 and 47; 5.15 stream keeps its only ABI; hello keeps 1.1 and 1.2.
	if strings.Join(names, ",") != "b,c,d,f,g,h" || excluded != 2 {
		t.Fatalf("retention kept %v (excluded %d)", names, excluded)
	}
}

func TestInReleaseOnlySHA512(t *testing.T) {
	body := "Origin: x\nSHA512:\n " + strings.Repeat("c", 128) + " 9 Packages\n- dash escaped is fine\n"
	inrel := "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n" + body + "-----BEGIN PGP SIGNATURE-----\nabc\n-----END PGP SIGNATURE-----\n"
	files, _, err := parseRelease(clearsignedBody([]byte(inrel)))
	if err != nil || files["Packages"].SHA512 != strings.Repeat("c", 128) || files["Packages"].Hash != "" || files["Packages"].Size != 9 {
		t.Fatalf("InRelease/SHA512: %+v %v", files, err)
	}
	if !strings.Contains(string(clearsignedBody([]byte(inrel))), "\ndash escaped is fine") {
		t.Fatal("dash-escaped lines must be unescaped")
	}
}

func TestParseRelease(t *testing.T) {
	rel := "Origin: Ubuntu\nComponents: main restricted\nMD5Sum:\n 0123 10 main/binary-amd64/Packages\nSHA256:\n " + strings.Repeat("a", 64) + " 10 main/binary-amd64/Packages\n " + strings.Repeat("b", 64) + " 5 main/binary-amd64/Packages.gz\n"
	files, comps, err := parseRelease([]byte(rel))
	if err != nil || len(files) != 2 || files["main/binary-amd64/Packages.gz"].Size != 5 || strings.Join(comps, " ") != "main restricted" {
		t.Fatalf("parseRelease: %v %v %v", files, comps, err)
	}
}

// fakeArchive is an in-memory APT server with a standard suite and a flat repo.
type fakeArchive struct {
	mu    sync.Mutex
	files map[string][]byte
	hits  map[string]int
}

func (f *fakeArchive) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := strings.TrimPrefix(r.URL.Path, "/")
	f.hits[p]++
	data, ok := f.files[p]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Write(data)
}

func (f *fakeArchive) hitsFor(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for k, v := range f.hits {
		if strings.HasPrefix(k, prefix) {
			n += v
		}
	}
	return n
}

func (f *fakeArchive) hitsExact(p string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits[p]
}

func gz(b []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(b)
	w.Close()
	return buf.Bytes()
}

type fakePkg struct{ name, version, file string }

// publish writes Packages indexes, a Release and InRelease for one suite.
// base is "ubuntu/dists/noble/" (standard) or "cuda/ubuntu2404/x86_64/" (flat);
// poolPrefix is prepended to Filename, files go under fileRoot.
func (f *fakeArchive) publish(base, fileRoot, poolPrefix string, flat bool, pkgs []fakePkg) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var idx strings.Builder
	for _, p := range pkgs {
		content := []byte("deb:" + p.name + ":" + p.version)
		f.files[path.Clean(fileRoot+poolPrefix+p.file)] = content
		fmt.Fprintf(&idx, "Package: %s\nVersion: %s\nArchitecture: amd64\nFilename: %s%s\nSize: %d\nSHA256: %s\nDescription: test\n multi-line\n\n", p.name, p.version, poolPrefix, p.file, len(content), sha256Hex(content))
	}
	plain := []byte(idx.String())
	packed := gz(plain)
	var listing []string
	add := func(rel string, data []byte, publishFile bool) {
		if publishFile {
			f.files[base+rel] = data
		}
		listing = append(listing, fmt.Sprintf(" %s %d %s", sha256Hex(data), len(data), rel))
	}
	if flat {
		add("Packages", plain, true)
		add("Packages.gz", packed, true)
	} else {
		add("main/binary-amd64/Packages", plain, false) // listed, not published (like Ubuntu)
		add("main/binary-amd64/Packages.gz", packed, true)
		tr := gz([]byte("Package: hello\nDescription-en: hi\n\n"))
		add("main/i18n/Translation-en.gz", tr, true)
		add("universe/binary-amd64/Packages.gz", gz(nil), true)
	}
	release := "Origin: Test\nComponents: main\nArchitectures: amd64\nSHA256:\n" + strings.Join(listing, "\n") + "\n"
	f.files[base+"Release"] = []byte(release)
	f.files[base+"InRelease"] = []byte("-----BEGIN PGP SIGNED MESSAGE-----\n\n" + release + "-----BEGIN PGP SIGNATURE-----\nx\n-----END PGP SIGNATURE-----\n")
}

func newMirrorEnv(t *testing.T) (*Proxy, *remote.Store, *fakeArchive, *httptest.Server) {
	t.Helper()
	dir := t.TempDir()
	blobs, err := cas.New(filepath.Join(dir, "cas"))
	if err != nil {
		t.Fatal(err)
	}
	store, err := remote.NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	fa := &fakeArchive{files: map[string][]byte{}, hits: map[string]int{}}
	srv := httptest.NewServer(fa)
	t.Cleanup(srv.Close)
	return NewProxy(store, filepath.Join(dir, "remotes"), blobs), store, fa, srv
}

func get(t *testing.T, p *Proxy, cfg remote.Config, rel string) (int, string, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/apt/x/"+rel, nil)
	if err := p.Serve(context.Background(), rec, req, cfg, rel); err != nil {
		return 404, "", ""
	}
	body, _ := io.ReadAll(rec.Body)
	return rec.Code, string(body), rec.Header().Get("X-Cache")
}

func TestMirrorStandardSuite(t *testing.T) {
	p, store, fa, srv := newMirrorEnv(t)
	pkgs := []fakePkg{
		{"hello", "1.0", "main/h/hello/hello_1.0_amd64.deb"},
		{"hello", "1.1", "main/h/hello/hello_1.1_amd64.deb"},
		{"linux-image-6.8.0-40-generic", "6.8.0-40.40", "main/l/linux/linux-image-6.8.0-40-generic_6.8.0-40.40_amd64.deb"},
		{"linux-image-6.8.0-45-generic", "6.8.0-45.45", "main/l/linux/linux-image-6.8.0-45-generic_6.8.0-45.45_amd64.deb"},
		{"linux-image-6.8.0-47-generic", "6.8.0-47.47", "main/l/linux/linux-image-6.8.0-47-generic_6.8.0-47.47_amd64.deb"},
	}
	fa.publish("ubuntu/dists/noble/", "ubuntu/", "pool/", false, pkgs)
	cfg, err := store.Create(remote.Config{Name: "ubuntu", Type: "apt", URL: srv.URL + "/ubuntu", Enabled: true,
		Mirror: &remote.APTMirror{Suites: []string{"noble"}, Components: []string{"main"}, KeepKernels: 2, KeepVersions: 1}})
	if err != nil {
		t.Fatal(err)
	}
	res, err := p.Mirror(context.Background(), cfg, nil)
	if err != nil {
		t.Fatalf("mirror: %v (%+v)", err, res)
	}
	// hello 1.0 (version retention) and kernel 40 (kernel retention) are excluded.
	if res.Packages != 3 || res.Downloaded != 3 || res.Excluded != 2 || res.Indexes != 2 {
		t.Fatalf("result: %+v", res)
	}
	if fa.hitsFor("ubuntu/pool/main/l/linux/linux-image-6.8.0-40") != 0 || fa.hitsFor("ubuntu/pool/main/h/hello/hello_1.0") != 0 {
		t.Fatal("excluded packages must not be downloaded")
	}
	before := fa.hitsFor("")
	for _, rel := range []string{"dists/noble/InRelease", "dists/noble/Release", "dists/noble/main/binary-amd64/Packages.gz", "dists/noble/main/i18n/Translation-en.gz", "pool/main/h/hello/hello_1.1_amd64.deb", "pool/main/l/linux/linux-image-6.8.0-47-generic_6.8.0-47.47_amd64.deb"} {
		if code, _, state := get(t, p, cfg, rel); code != 200 || state != "HIT" {
			t.Fatalf("%s: %d %s", rel, code, state)
		}
	}
	// by-hash: the Packages.gz digest from the Release file is served from blobs.
	idx := fa.files["ubuntu/dists/noble/main/binary-amd64/Packages.gz"]
	if code, body, _ := get(t, p, cfg, "dists/noble/main/binary-amd64/by-hash/SHA256/"+sha256Hex(idx)); code != 200 || body != string(idx) {
		t.Fatalf("by-hash: %d", code)
	}
	if fa.hitsFor("") != before {
		t.Fatal("mirrored content must be served without contacting the upstream")
	}

	// Upstream publishes hello 1.2 and kernel 48. Until the next sync clients
	// keep seeing the old snapshot.
	pkgs = append(pkgs, fakePkg{"hello", "1.2", "main/h/hello/hello_1.2_amd64.deb"}, fakePkg{"linux-image-6.8.0-48-generic", "6.8.0-48.48", "main/l/linux/linux-image-6.8.0-48-generic_6.8.0-48.48_amd64.deb"})
	fa.publish("ubuntu/dists/noble/", "ubuntu/", "pool/", false, pkgs)
	_, oldRelease, _ := get(t, p, cfg, "dists/noble/Release")
	if !strings.Contains(oldRelease, sha256Hex(fa.files["ubuntu/dists/noble/Release"])[:0]) || fa.hitsExact("ubuntu/dists/noble/Release") != 1 {
		t.Fatal("index must not be revalidated outside a sync")
	}
	res, err = p.Mirror(context.Background(), cfg, nil)
	if err != nil {
		t.Fatalf("second mirror: %v", err)
	}
	if res.Downloaded != 2 || res.Present != 1 || res.Pruned != 2 {
		t.Fatalf("second result: %+v", res)
	}
	if _, newRelease, _ := get(t, p, cfg, "dists/noble/Release"); newRelease == oldRelease {
		t.Fatal("sync must switch to the new snapshot")
	}
	// A pruned version is no longer in the mirror but still fetched on demand.
	before = fa.hitsFor("ubuntu/pool/main/h/hello/hello_1.1")
	if code, body, state := get(t, p, cfg, "pool/main/h/hello/hello_1.1_amd64.deb"); code != 200 || body != "deb:hello:1.1" || state != "MISS" || fa.hitsFor("ubuntu/pool/main/h/hello/hello_1.1") != before+1 {
		t.Fatalf("pruned package on demand: %d %q %s", code, body, state)
	}
}

func TestMirrorFlatRepoAndSafety(t *testing.T) {
	saved := retryDelays
	retryDelays = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	t.Cleanup(func() { retryDelays = saved })
	p, store, fa, srv := newMirrorEnv(t)
	fa.publish("cuda/ubuntu2404/x86_64/", "cuda/ubuntu2404/x86_64/", "./", true, []fakePkg{
		{"cuda-toolkit-12-6", "12.6.1-1", "cuda-toolkit-12-6_12.6.1-1_amd64.deb"},
		{"cuda-toolkit-12-6", "12.6.2-1", "cuda-toolkit-12-6_12.6.2-1_amd64.deb"},
	})
	cfg, err := store.Create(remote.Config{Name: "cuda", Type: "apt", URL: srv.URL + "/cuda", Enabled: true,
		Mirror: &remote.APTMirror{Suites: []string{"ubuntu2404/x86_64"}, Flat: true}})
	if err != nil {
		t.Fatal(err)
	}
	// Space guard: refuse when the download does not fit.
	p.SetSpaceCheck(func() int64 { return 1 << 30 })
	if _, err := p.Mirror(context.Background(), cfg, nil); err == nil || !strings.Contains(err.Error(), "not enough free space") {
		t.Fatalf("expected space error, got %v", err)
	}
	if _, ok := p.readMeta(cfg, "ubuntu2404/x86_64/InRelease"); ok {
		t.Fatal("a refused sync must not publish indexes")
	}
	if fa.hitsFor("cuda/ubuntu2404/x86_64/cuda-") != 0 {
		t.Fatal("a refused sync must not download packages")
	}
	p.SetSpaceCheck(func() int64 { return 100 << 30 })
	res, err := p.Mirror(context.Background(), cfg, nil)
	if err != nil || res.Downloaded != 2 || res.Indexes != 2 {
		t.Fatalf("flat mirror: %v %+v", err, res)
	}
	before := fa.hitsFor("")
	for _, rel := range []string{"ubuntu2404/x86_64/InRelease", "ubuntu2404/x86_64/Packages.gz", "ubuntu2404/x86_64/cuda-toolkit-12-6_12.6.2-1_amd64.deb"} {
		if code, _, state := get(t, p, cfg, rel); code != 200 || state != "HIT" {
			t.Fatalf("%s: %d %s", rel, code, state)
		}
	}
	if fa.hitsFor("") != before {
		t.Fatal("flat mirror content must come from the cache")
	}
	// A corrupted upstream package fails the sync and keeps the old snapshot.
	fa.publish("cuda/ubuntu2404/x86_64/", "cuda/ubuntu2404/x86_64/", "./", true, []fakePkg{
		{"cuda-toolkit-12-6", "12.6.3-1", "cuda-toolkit-12-6_12.6.3-1_amd64.deb"},
	})
	fa.mu.Lock()
	fa.files["cuda/ubuntu2404/x86_64/cuda-toolkit-12-6_12.6.3-1_amd64.deb"] = []byte("tampered")
	fa.mu.Unlock()
	_, oldIdx, _ := get(t, p, cfg, "ubuntu2404/x86_64/Packages.gz")
	res, err = p.Mirror(context.Background(), cfg, nil)
	if err == nil || res.Failed != 1 || !strings.Contains(strings.Join(res.Errors, " "), "sha256 mismatch") {
		t.Fatalf("tampered package should fail the sync: %v %+v", err, res)
	}
	if _, idx, _ := get(t, p, cfg, "ubuntu2404/x86_64/Packages.gz"); idx != oldIdx {
		t.Fatal("failed sync must keep serving the previous snapshot")
	}
}

// flakyArchive cuts the first responses for package files short.
type flakyArchive struct {
	*fakeArchive
	mu       sync.Mutex
	failLeft int
}

func (f *flakyArchive) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasSuffix(r.URL.Path, ".deb") {
		f.mu.Lock()
		fail := f.failLeft > 0
		if fail {
			f.failLeft--
		}
		f.mu.Unlock()
		if fail {
			// Promise more bytes than we send, then drop the connection.
			w.Header().Set("Content-Length", "1000")
			w.Write([]byte("partial"))
			if hj, ok := w.(http.Hijacker); ok {
				if c, _, err := hj.Hijack(); err == nil {
					c.Close()
				}
			}
			return
		}
	}
	f.fakeArchive.ServeHTTP(w, r)
}

func TestMirrorRetriesTransientFailures(t *testing.T) {
	saved := retryDelays
	retryDelays = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	t.Cleanup(func() { retryDelays = saved })
	p, store, fa, _ := newMirrorEnv(t)
	flaky := &flakyArchive{fakeArchive: fa, failLeft: 2}
	srv := httptest.NewServer(flaky)
	t.Cleanup(srv.Close)
	fa.publish("cuda/ubuntu2404/x86_64/", "cuda/ubuntu2404/x86_64/", "./", true, []fakePkg{{"cuda-a", "1.0", "cuda-a_1.0_amd64.deb"}})
	cfg, err := store.Create(remote.Config{Name: "flaky", Type: "apt", URL: srv.URL + "/cuda", Enabled: true,
		Mirror: &remote.APTMirror{Suites: []string{"ubuntu2404/x86_64"}, Flat: true, Concurrency: 1}})
	if err != nil {
		t.Fatal(err)
	}
	res, err := p.Mirror(context.Background(), cfg, nil)
	if err != nil || res.Downloaded != 1 || res.Failed != 0 {
		t.Fatalf("two dropped connections should be retried: %v %+v", err, res)
	}
	// A file that keeps failing is reported after the retries run out.
	flaky.mu.Lock()
	flaky.failLeft = 100
	flaky.mu.Unlock()
	fa.publish("cuda/ubuntu2404/x86_64/", "cuda/ubuntu2404/x86_64/", "./", true, []fakePkg{{"cuda-a", "1.1", "cuda-a_1.1_amd64.deb"}})
	res, err = p.Mirror(context.Background(), cfg, nil)
	if err == nil || res.Failed != 1 {
		t.Fatalf("persistent failure should fail the sync: %v %+v", err, res)
	}
}

func TestMirrorValidation(t *testing.T) {
	cases := []remote.Config{
		{Name: "hf", Type: "huggingface", URL: "https://huggingface.co", Mirror: &remote.APTMirror{Suites: []string{"noble"}}},
		{Name: "a", Type: "apt", URL: "http://x", Mirror: &remote.APTMirror{}},
		{Name: "b", Type: "apt", URL: "http://x", Mirror: &remote.APTMirror{Suites: []string{"../etc"}}},
		{Name: "c", Type: "apt", URL: "http://x", Mirror: &remote.APTMirror{Suites: []string{"."}}},
	}
	for _, c := range cases {
		if err := remote.Validate(&c); err == nil {
			t.Errorf("%s: expected a validation error", c.Name)
		}
	}
	ok := remote.Config{Name: "d", Type: "apt", URL: "http://x", Mirror: &remote.APTMirror{Suites: []string{" noble ", "noble-updates/"}}}
	if err := remote.Validate(&ok); err != nil || strings.Join(ok.Mirror.Suites, ",") != "noble,noble-updates" || ok.Mirror.Architectures[0] != "amd64" || ok.Mirror.Concurrency != 6 {
		t.Fatalf("normalise: %v %+v", err, ok.Mirror)
	}
}
