package vulngate

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ladon/internal/apt"
	"ladon/internal/pypi"
	"ladon/internal/remote"
	"ladon/internal/storage/cas"
	"ladon/internal/transfer"
	"ladon/internal/vuln"
)

// upstream is an in-memory package archive (APT and PyPI).
type upstream struct {
	mu    sync.Mutex
	files map[string][]byte
	hits  map[string]int
}

func (u *upstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	u.mu.Lock()
	defer u.mu.Unlock()
	p := strings.TrimPrefix(r.URL.Path, "/")
	u.hits[p]++
	data, ok := u.files[p]
	if !ok {
		http.NotFound(w, r)
		return
	}
	if strings.HasSuffix(p, "/") {
		w.Header().Set("Content-Type", "application/vnd.pypi.simple.v1+json")
	}
	w.Write(data)
}

func (u *upstream) hit(p string) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.hits[p]
}

func (u *upstream) put(p string, data []byte) {
	u.mu.Lock()
	u.files[p] = data
	u.mu.Unlock()
}

type debPkg struct {
	name, version, source, component string
	data                             []byte // file content; a placeholder when nil
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func gz(b []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(b)
	w.Close()
	return buf.Bytes()
}

// publish writes a suite (dists/<suite>) with one Packages.gz per component.
func (u *upstream) publish(suite string, header string, pkgs []debPkg) {
	byComp := map[string]*strings.Builder{}
	for _, p := range pkgs {
		comp := p.component
		if comp == "" {
			comp = "main"
		}
		data := p.data
		if data == nil {
			data = []byte("deb " + p.name + " " + p.version)
		}
		file := fmt.Sprintf("pool/%s/%s/%s/%s_%s_amd64.deb", comp, p.name[:1], p.name, p.name, p.version[strings.Index(p.version, ":")+1:])
		u.put(file, data)
		b := byComp[comp]
		if b == nil {
			b = &strings.Builder{}
			byComp[comp] = b
		}
		fmt.Fprintf(b, "Package: %s\nVersion: %s\nArchitecture: amd64\n", p.name, p.version)
		if p.source != "" {
			fmt.Fprintf(b, "Source: %s\n", p.source)
		}
		fmt.Fprintf(b, "Filename: %s\nSize: %d\nSHA256: %s\n\n", file, len(data), sum(data))
	}
	var rel strings.Builder
	rel.WriteString(header)
	rel.WriteString("Architectures: amd64\nComponents: main\nSHA256:\n")
	comps := make([]string, 0, len(byComp))
	for c := range byComp {
		comps = append(comps, c)
	}
	sort.Strings(comps)
	for _, c := range comps {
		idx := gz([]byte(byComp[c].String()))
		u.put("dists/"+suite+"/"+c+"/binary-amd64/Packages.gz", idx)
		fmt.Fprintf(&rel, " %s %d %s/binary-amd64/Packages.gz\n", sum(idx), len(idx), c)
	}
	u.put("dists/"+suite+"/Release", []byte(rel.String()))
}

func ubuntuHeader(suite string) string {
	return "Origin: Ubuntu\nLabel: Ubuntu\nSuite: " + suite + "\nCodename: noble\nVersion: 24.04\n"
}

// buildDeb makes a real .deb whose data archive holds the given files.
func buildDeb(t *testing.T, name, version string, files map[string]string) []byte {
	t.Helper()
	tarball := func(entries map[string]string) []byte {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(zw)
		for n, c := range entries {
			tw.WriteHeader(&tar.Header{Name: "./" + n, Mode: 0o644, Size: int64(len(c)), Typeflag: tar.TypeReg})
			tw.Write([]byte(c))
		}
		tw.Close()
		zw.Close()
		return buf.Bytes()
	}
	var out bytes.Buffer
	out.WriteString("!<arch>\n")
	member := func(n string, data []byte) {
		fmt.Fprintf(&out, "%-16s%-12d%-6d%-6d%-8s%-10d`\n", n, 0, 0, 0, "100644", len(data))
		out.Write(data)
		if len(data)%2 == 1 {
			out.WriteByte('\n')
		}
	}
	member("debian-binary", []byte("2.0\n"))
	member("control.tar.gz", tarball(map[string]string{"control": "Package: " + name + "\nVersion: " + version + "\nArchitecture: amd64\n"}))
	member("data.tar.gz", tarball(files))
	return out.Bytes()
}

type env struct {
	t      *testing.T
	gate   *Gate
	apt    *apt.Proxy
	pypi   *pypi.Proxy
	rs     *remote.Store
	up     *upstream
	url    string
	trivy  *vuln.StubScanner
	grype  *vuln.StubScanner
	policy vuln.Policy
	// curlBad flips a new advisory on, as a database update would.
	curlBad atomic.Bool
	dir     string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	blobs, err := cas.New(filepath.Join(dir, "cas"))
	if err != nil {
		t.Fatal(err)
	}
	rs, err := remote.NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, rs: rs, dir: dir}
	e.up = &upstream{files: map[string][]byte{}, hits: map[string]int{}}
	srv := httptest.NewServer(e.up)
	t.Cleanup(srv.Close)
	e.url = srv.URL
	e.apt = apt.NewProxy(rs, filepath.Join(dir, "remotes"), blobs)
	e.pypi = pypi.NewProxy(rs, filepath.Join(dir, "remotes"), blobs)

	built := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	common := func(c vuln.StubComponent) []vuln.StubFinding {
		var out []vuln.StubFinding
		switch {
		case strings.HasPrefix(c.PURL, "pkg:deb/ubuntu/libssl3@") && apt.CompareVersions(c.Version, "3.0.2") < 0:
			if c.Source != "openssl" {
				t.Errorf("source package not carried to the scanner: %+v", c)
			}
			out = append(out, vuln.StubFinding{ID: "CVE-2026-0001", Severity: "high", Fixed: "3.0.2"})
		case strings.HasPrefix(c.PURL, "pkg:deb/ubuntu/curl@") && e.curlBad.Load():
			out = append(out, vuln.StubFinding{ID: "CVE-2026-0009", Severity: "critical"})
		case strings.HasPrefix(c.PURL, "pkg:deb/ubuntu/vim@") && apt.CompareVersions(c.Version, "2:9.1") < 0:
			out = append(out, vuln.StubFinding{ID: "CVE-2026-0003", Severity: "medium", Fixed: "2:9.1"})
		case strings.HasPrefix(c.PURL, "pkg:pypi/pyyaml@") && pypi.CompareVersions(c.Version, "5.4") < 0:
			out = append(out, vuln.StubFinding{ID: "CVE-2020-14343", Severity: "critical", Fixed: "5.4"})
		case strings.HasPrefix(c.PURL, "pkg:golang/example.com/badlib@") && c.Version == "1.0.0":
			out = append(out, vuln.StubFinding{ID: "CVE-2026-0005", Severity: "high", Fixed: "1.0.1"})
		}
		return out
	}
	e.trivy = vuln.NewStubScanner("trivy", built, common)
	e.grype = vuln.NewStubScanner("grype", built, func(c vuln.StubComponent) []vuln.StubFinding {
		out := common(c)
		for i := range out {
			// Grype names the advisory and relates the CVE.
			if out[i].ID == "CVE-2020-14343" {
				out[i] = vuln.StubFinding{ID: "GHSA-8q59-q68h-6hv4", Related: []string{"CVE-2020-14343"}, Severity: out[i].Severity, Fixed: out[i].Fixed}
			}
		}
		// Only Grype knows this one: either scanner blocks.
		if strings.HasPrefix(c.PURL, "pkg:deb/ubuntu/zlib1g@") {
			out = append(out, vuln.StubFinding{ID: "CVE-2026-0002", Severity: "critical"})
		}
		return out
	})
	// The content inventory of an unpacked package: one component per
	// "<module>@<version>" line of usr/share/modules.txt.
	e.trivy.Inventory = func(d string) []vuln.StubComponent {
		data, err := os.ReadFile(filepath.Join(d, "usr", "share", "modules.txt"))
		if err != nil {
			return nil
		}
		var out []vuln.StubComponent
		for _, line := range strings.Fields(string(data)) {
			n, v, _ := strings.Cut(line, "@")
			out = append(out, vuln.StubComponent{Name: n, Version: v, PURL: "pkg:golang/" + n + "@" + v})
		}
		return out
	}
	vdir := filepath.Join(dir, "vuln")
	ps, err := vuln.NewPolicyStore(vdir)
	if err != nil {
		t.Fatal(err)
	}
	e.policy = vuln.DefaultPolicy()
	e.policy.Enabled = true
	if _, err := ps.Put(e.policy, "test"); err != nil {
		t.Fatal(err)
	}
	e.gate = New(vuln.NewEngine(vdir, ps, e.trivy, e.grype), vdir, rs, e.apt, e.pypi)
	e.apt.SetGate(e.gate)
	e.pypi.SetGate(e.gate)
	return e
}

func (e *env) setPolicy(fn func(p *vuln.Policy)) {
	e.t.Helper()
	p := e.gate.Engine().Policy()
	fn(&p)
	if _, err := e.gate.Engine().Policies().Put(p, "test"); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) remote(cfg remote.Config) remote.Config {
	e.t.Helper()
	cfg.Enabled = true
	if cfg.URL == "" {
		cfg.URL = e.url
	}
	out, err := e.rs.Create(cfg)
	if err != nil {
		e.t.Fatal(err)
	}
	return out
}

// get requests rel through the APT proxy and returns the status-like outcome.
func (e *env) get(cfg remote.Config, rel string) (int, string, error) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/apt/"+cfg.Name+"/"+rel, nil)
	err := e.apt.Serve(context.Background(), rec, req, cfg, rel)
	return rec.Code, rec.Body.String(), err
}

// settle waits for queued fix resolution to finish.
func (e *env) settle(name string) {
	e.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		e.gate.fixMu.Lock()
		pending := e.gate.fixPending[name]
		e.gate.fixMu.Unlock()
		if !pending {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	e.gate.ResolveAptFixes(context.Background(), name)
}

func blockedErr(t *testing.T, err error) *apt.BlockedError {
	t.Helper()
	var be *apt.BlockedError
	if !errors.As(err, &be) {
		t.Fatalf("want a refusal, got %v", err)
	}
	return be
}

const (
	sslOld = "pool/main/l/libssl3/libssl3_3.0.1_amd64.deb"
	sslNew = "pool/main/l/libssl3/libssl3_3.0.2_amd64.deb"
	curl   = "pool/main/c/curl/curl_8.0_amd64.deb"
	zlib   = "pool/main/z/zlib1g/zlib1g_1.3_amd64.deb"
	vimOld = "pool/main/v/vim/vim_9.0_amd64.deb"
)

func (e *env) publishUbuntu() {
	e.up.publish("noble", ubuntuHeader("noble"), []debPkg{
		{name: "libssl3", version: "3.0.1", source: "openssl"},
		{name: "curl", version: "8.0"},
		{name: "zlib1g", version: "1.3", source: "zlib"},
		{name: "vim", version: "2:9.0"},
	})
	e.up.publish("noble-security", ubuntuHeader("noble-security"), []debPkg{
		{name: "libssl3", version: "3.0.2", source: "openssl"},
	})
}

func TestMirrorNeverHoldsBlockedPackages(t *testing.T) {
	e := newEnv(t)
	e.publishUbuntu()
	cfg := e.remote(remote.Config{Name: "ubuntu", Type: remote.TypeAPT, Mirror: &remote.APTMirror{Suites: []string{"noble", "noble-security"}, Architectures: []string{"amd64"}, KeepVersions: 1}})
	ctx := context.Background()
	res, err := e.apt.Mirror(ctx, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	// libssl3 3.0.1 (high, fixed) and zlib1g (critical, Grype only, no fix) stay out.
	if res.Blocked != 2 || res.Packages != 3 {
		t.Fatalf("blocked=%d packages=%d, want 2 and 3: %+v", res.Blocked, res.Packages, res)
	}
	if e.up.hit(sslOld) != 0 || e.up.hit(zlib) != 0 {
		t.Fatal("blocked packages must never be downloaded")
	}
	for _, rel := range []string{sslNew, curl, vimOld} {
		if code, _, err := e.get(cfg, rel); err != nil || code != 200 {
			t.Fatalf("%s should be served: %d %v", rel, code, err)
		}
	}
	// The medium finding on vim does not block under the default policy.
	_, _, err = e.get(cfg, sslOld)
	be := blockedErr(t, err)
	if be.Pending || !strings.Contains(be.Reason, "CVE-2026-0001") {
		t.Fatalf("refusal should name the finding: %+v", be)
	}
	if e.up.hit(sslOld) != 0 {
		t.Fatal("a refused request must not reach the upstream")
	}

	e.settle("ubuntu")
	list, total := e.gate.Blocked(ctx, "ubuntu", "", 0)
	if total != 2 {
		t.Fatalf("blocked list: %+v", list)
	}
	byName := map[string]BlockedPackage{}
	for _, b := range list {
		byName[b.Name] = b
	}
	ssl := byName["libssl3"]
	if ssl.Fix == nil || !ssl.Fix.Available || ssl.Fix.Offered != "3.0.2" || !ssl.Fix.Held || ssl.Fix.Path != sslNew {
		t.Fatalf("the fixed libssl3 is mirrored and should be reported available: %+v", ssl.Fix)
	}
	if got := strings.Join(ssl.Findings[0].Scanners, "+"); got != "grype+trivy" {
		t.Fatalf("both scanners reported it: %s", got)
	}
	if only, n := e.gate.Blocked(ctx, "ubuntu", "ssl", 0); n != 1 || only[0].Name != "libssl3" {
		t.Fatalf("name filter: %+v", only)
	}
	if rest, n := e.gate.Blocked(ctx, "ubuntu", "!ssl", 0); n != 1 || rest[0].Name != "zlib1g" {
		t.Fatalf("negated name filter: %+v", rest)
	}
	if z := byName["zlib1g"]; z.Fix == nil || z.Fix.Available || !strings.Contains(z.Fix.Note, "no fixed version") {
		t.Fatalf("zlib1g has no fix: %+v", z.Fix)
	}
	_, _, err = e.get(cfg, sslOld)
	if be := blockedErr(t, err); !strings.Contains(be.Reason, "use 3.0.2") {
		t.Fatalf("refusal should point at the fix: %s", be.Reason)
	}

	// A database update brings a new critical advisory for curl: the
	// held file is purged and refused from then on.
	e.curlBad.Store(true)
	e.trivy.SetBuilt(time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC))
	e.grype.SetBuilt(time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC))
	if _, err := e.gate.Engine().UpdateDBs(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.gate.RescanAll(ctx, "test"); err != nil {
		t.Fatal(err)
	}
	if run := e.gate.Run(); run.Purged != 1 || run.Running {
		t.Fatalf("one held file should be purged: %+v", run)
	}
	if _, held := e.apt.CachedMeta(ctx, cfg, curl); held {
		t.Fatal("curl must not be kept after the advisory")
	}
	if _, _, err := e.get(cfg, curl); !errors.Is(err, apt.ErrBlocked) {
		t.Fatalf("curl should be refused now: %v", err)
	}
	// The next sync leaves it out as well.
	res, err = e.apt.Mirror(ctx, cfg, nil)
	if err != nil || res.Blocked != 3 || e.up.hit(curl) != 1 {
		t.Fatalf("resync: %+v err=%v curl fetched %d times", res, err, e.up.hit(curl))
	}

	// Accepting the risk for one CVE lets the package back in.
	e.setPolicy(func(p *vuln.Policy) { p.AllowIDs = []string{"CVE-2026-0009"} })
	if res, err = e.apt.Mirror(ctx, cfg, nil); err != nil || res.Blocked != 2 {
		t.Fatalf("after allow-listing: %+v %v", res, err)
	}
	if code, _, err := e.get(cfg, curl); err != nil || code != 200 {
		t.Fatalf("allow-listed curl should be served: %d %v", code, err)
	}

	e.settle("ubuntu")
	sums := e.gate.Summary(ctx)
	if len(sums) != 1 || !sums[0].Reviewed || sums[0].Blocked != 2 || sums[0].FixAvailable != 1 || sums[0].Unfixed != 1 || sums[0].Coverage != "advisories" {
		t.Fatalf("summary: %+v", sums)
	}
}

func TestPullThroughReviewsBeforeFetching(t *testing.T) {
	e := newEnv(t)
	e.publishUbuntu()
	cfg := e.remote(remote.Config{Name: "ubuntu", Type: remote.TypeAPT})
	ctx := context.Background()
	// The client runs apt-get update for noble only.
	if code, _, err := e.get(cfg, "dists/noble/Release"); err != nil || code != 200 {
		t.Fatalf("Release: %d %v", code, err)
	}
	// It then asks for packages; Ladon reviews the index first.
	if code, _, err := e.get(cfg, curl); err != nil || code != 200 {
		t.Fatalf("clean package should be served: %d %v", code, err)
	}
	_, _, err := e.get(cfg, sslOld)
	blockedErr(t, err)
	if e.up.hit(sslOld) != 0 {
		t.Fatal("the vulnerable package must not be pulled through")
	}
	if _, _, err := e.get(cfg, "pool/main/n/nope/nope_1_amd64.deb"); !errors.Is(err, apt.ErrBlocked) {
		t.Fatalf("an unlisted package has no verdict and is refused: %v", err)
	}

	// The fix lives in noble-security, which no client has used yet:
	// Ladon locates it upstream and fetches it.
	e.settle("ubuntu")
	list, _ := e.gate.Blocked(ctx, "ubuntu", "", 0)
	var ssl *BlockedPackage
	for i := range list {
		if list[i].Name == "libssl3" {
			ssl = &list[i]
		}
	}
	if ssl == nil || ssl.Fix == nil || !ssl.Fix.Available || ssl.Fix.Offered != "3.0.2" || !ssl.Fix.Held {
		t.Fatalf("the fix should be located and held: %+v", ssl)
	}
	if _, held := e.apt.CachedMeta(ctx, cfg, sslNew); !held || e.up.hit(sslNew) != 1 {
		t.Fatal("the fixed package should be in the cache")
	}
	found := false
	for _, ev := range e.gate.Events(0) {
		if ev.Action == "fix-fetched" && ev.Version == "3.0.2" {
			found = true
		}
	}
	if !found {
		t.Fatalf("fix-fetched event missing: %+v", e.gate.Events(0))
	}

	// A file cached before the gate was on is purged by the re-check.
	e.setPolicy(func(p *vuln.Policy) { p.Enabled = false })
	if code, _, err := e.get(cfg, zlib); err != nil || code != 200 {
		t.Fatalf("with the gate off everything is served: %d %v", code, err)
	}
	e.setPolicy(func(p *vuln.Policy) { p.Enabled = true })
	if err := e.gate.RescanAll(ctx, "test"); err != nil {
		t.Fatal(err)
	}
	if _, held := e.apt.CachedMeta(ctx, cfg, zlib); held {
		t.Fatal("zlib1g was cached while the gate was off and must be purged")
	}
}

func TestReportModeAndFailClosed(t *testing.T) {
	e := newEnv(t)
	e.publishUbuntu()
	cfg := e.remote(remote.Config{Name: "ubuntu", Type: remote.TypeAPT})
	e.get(cfg, "dists/noble/Release")

	e.setPolicy(func(p *vuln.Policy) { p.Mode = vuln.ModeReport })
	if code, _, err := e.get(cfg, sslOld); err != nil || code != 200 {
		t.Fatalf("report mode serves and records: %d %v", code, err)
	}
	evs := e.gate.Events(0)
	if len(evs) == 0 || evs[0].Action != "refused" || !evs[0].Reported {
		t.Fatalf("report mode should record what it would refuse: %+v", evs)
	}

	// A scanner that cannot run means no verdict: nothing is served.
	e.setPolicy(func(p *vuln.Policy) { p.Mode = vuln.ModeEnforce })
	other := e.remote(remote.Config{Name: "ubuntu2", Type: remote.TypeAPT})
	e.get(other, "dists/noble/Release")
	// A new database version, so earlier verdicts no longer count.
	e.grype.SetBuilt(time.Date(2026, 11, 3, 0, 0, 0, 0, time.UTC))
	if _, err := e.gate.Engine().UpdateDBs(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.grype.Fail = errors.New("database is corrupt")
	_, _, err := e.get(other, curl)
	if be := blockedErr(t, err); !be.Pending {
		t.Fatalf("a failed scan is a pending refusal: %+v", be)
	}
	if e.up.hit(curl) != 0 {
		t.Fatal("nothing may be fetched without a verdict")
	}
	e.setPolicy(func(p *vuln.Policy) { p.FailOpen = true })
	if code, _, err := e.get(other, curl); err != nil || code != 200 {
		t.Fatalf("fail-open serves: %d %v", code, err)
	}
	e.grype.Fail = nil

	// Exempt remotes are not gated at all.
	e.setPolicy(func(p *vuln.Policy) { p.FailOpen = false; p.ExemptRemotes = []string{"ubuntu2"} })
	if code, _, err := e.get(other, sslOld); err != nil || code != 200 {
		t.Fatalf("exempt remote: %d %v", code, err)
	}
}

func TestVendorRepositoryIsReviewedByContent(t *testing.T) {
	e := newEnv(t)
	bad := buildDeb(t, "vendor-tool", "1.0", map[string]string{"usr/bin/tool": "binary", "usr/share/modules.txt": "example.com/badlib@1.0.0 example.com/ok@2.0.0\n"})
	good := buildDeb(t, "vendor-tool", "1.1", map[string]string{"usr/bin/tool": "binary", "usr/share/modules.txt": "example.com/badlib@1.0.1\n"})
	plain := buildDeb(t, "vendor-data", "3.0", map[string]string{"usr/share/data.bin": "data"})
	var idx strings.Builder
	for name, data := range map[string][]byte{"vendor-tool_1.0_amd64.deb": bad, "vendor-tool_1.1_amd64.deb": good, "vendor-data_3.0_amd64.deb": plain} {
		e.up.put("stable/amd64/"+name, data)
		parts := strings.Split(strings.TrimSuffix(name, "_amd64.deb"), "_")
		fmt.Fprintf(&idx, "Package: %s\nVersion: %s\nArchitecture: amd64\nFilename: ./%s\nSize: %d\nSHA256: %s\n\n", parts[0], parts[1], name, len(data), sum(data))
	}
	packages := gz([]byte(idx.String()))
	e.up.put("stable/amd64/Packages.gz", packages)
	e.up.put("stable/amd64/Release", []byte(fmt.Sprintf("Origin: Vendor Inc\nLabel: Vendor\nSHA256:\n %s %d Packages.gz\n", sum(packages), len(packages))))
	ctx := context.Background()

	// As a mirror: the vulnerable build is fetched, inspected and dropped.
	m := e.remote(remote.Config{Name: "vendor", Type: remote.TypeAPT, Mirror: &remote.APTMirror{Suites: []string{"stable/amd64"}, Flat: true, Architectures: []string{"amd64"}}})
	res, err := e.apt.Mirror(ctx, m, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Blocked != 1 || res.Packages != 2 {
		t.Fatalf("one of three vendor packages should be refused: %+v", res)
	}
	if _, held := e.apt.CachedMeta(ctx, m, "stable/amd64/vendor-tool_1.0_amd64.deb"); held {
		t.Fatal("the vulnerable build must not be held")
	}
	if code, _, err := e.get(m, "stable/amd64/vendor-tool_1.1_amd64.deb"); err != nil || code != 200 {
		t.Fatalf("fixed build: %d %v", code, err)
	}
	if _, _, err := e.get(m, "stable/amd64/vendor-tool_1.0_amd64.deb"); !errors.Is(err, apt.ErrBlocked) {
		t.Fatalf("vulnerable build should be refused: %v", err)
	}
	e.settle("vendor")
	list, total := e.gate.Blocked(ctx, "vendor", "", 0)
	if total != 1 || list[0].Findings[0].Component != "example.com/badlib 1.0.0" || list[0].Fix == nil || list[0].Fix.Offered != "1.1" {
		t.Fatalf("content finding should name the bundled library and the clean build: %+v", list)
	}
	if s := e.gate.Summary(ctx); s[0].Coverage != "content" || s[0].Blocked != 1 {
		t.Fatalf("summary: %+v", s)
	}

	// As a pull-through cache: fetched, inspected, then served or dropped.
	p := e.remote(remote.Config{Name: "vendor-cache", Type: remote.TypeAPT})
	if code, _, err := e.get(p, "stable/amd64/vendor-data_3.0_amd64.deb"); err != nil || code != 200 {
		t.Fatalf("clean vendor package: %d %v", code, err)
	}
	_, _, err = e.get(p, "stable/amd64/vendor-tool_1.0_amd64.deb")
	blockedErr(t, err)
	if _, held := e.apt.CachedMeta(ctx, p, "stable/amd64/vendor-tool_1.0_amd64.deb"); held {
		t.Fatal("a refused package must not stay in the cache")
	}
}

func TestPyPIGate(t *testing.T) {
	e := newEnv(t)
	files := []string{"PyYAML-5.3.tar.gz", "PyYAML-5.3-cp312-cp312-linux_x86_64.whl", "PyYAML-5.4.tar.gz", "PyYAML-5.4-cp312-cp312-linux_x86_64.whl", "PyYAML-6.0-cp312-cp312-linux_x86_64.whl"}
	var links []map[string]interface{}
	for _, f := range files {
		data := []byte("file " + f)
		e.up.put("packages/"+f, data)
		links = append(links, map[string]interface{}{"filename": f, "url": e.url + "/packages/" + f, "hashes": map[string]string{"sha256": sum(data)}})
	}
	index, _ := json.Marshal(map[string]interface{}{"meta": map[string]string{"api-version": "1.1"}, "name": "pyyaml", "files": links})
	e.up.put("simple/pyyaml/", index)
	cfg := e.remote(remote.Config{Name: "pypi", Type: remote.TypePyPI, URL: e.url + "/simple"})
	ctx := context.Background()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/pypi/pypi/simple/pyyaml/", nil)
	req.Header.Set("Accept", "application/vnd.pypi.simple.v1+json")
	if err := e.pypi.ServeProject(ctx, rec, req, cfg, "pyyaml", "/pypi/pypi"); err != nil {
		t.Fatal(err)
	}
	body := rec.Body.String()
	if strings.Contains(body, "PyYAML-5.3") || !strings.Contains(body, "PyYAML-5.4") || !strings.Contains(body, "PyYAML-6.0") {
		t.Fatalf("the vulnerable version should be left out of the index: %s", body)
	}

	// A client pinned to the vulnerable version is refused, and the
	// matching file of the fixed version is fetched for it.
	_, err := e.pypi.Fetch(ctx, cfg, "pyyaml", "PyYAML-5.3-cp312-cp312-linux_x86_64.whl")
	var be *pypi.BlockedError
	if !errors.As(err, &be) || !strings.Contains(be.Reason, "CVE-2020-14343") || !strings.Contains(be.Reason, "use 6.0") {
		t.Fatalf("refusal should name the CVE and the version to use: %v", err)
	}
	if e.up.hit("packages/PyYAML-5.3-cp312-cp312-linux_x86_64.whl") != 0 {
		t.Fatal("the vulnerable file must not be pulled through")
	}
	deadline := time.Now().Add(5 * time.Second)
	for e.up.hit("packages/PyYAML-6.0-cp312-cp312-linux_x86_64.whl") == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if e.up.hit("packages/PyYAML-6.0-cp312-cp312-linux_x86_64.whl") != 1 {
		t.Fatal("the fixed wheel should be fetched ahead of the retry")
	}
	if _, err := e.pypi.Fetch(ctx, cfg, "pyyaml", "PyYAML-5.4.tar.gz"); err != nil {
		t.Fatalf("fixed version: %v", err)
	}
	list, total := e.gate.Blocked(ctx, "pypi", "", 0)
	if total != 1 || list[0].Version != "5.3" || list[0].Fix == nil || !list[0].Fix.Available {
		t.Fatalf("blocked list: %+v", list)
	}
	// The advisory is listed once, with the scanner-specific id as alias.
	if f := list[0].Findings[0]; f.ID != "CVE-2020-14343" || len(f.Aliases) != 1 || len(f.Scanners) != 2 {
		t.Fatalf("findings should merge across scanners: %+v", f)
	}

	// A file cached while the gate was off is purged by the re-check.
	e.setPolicy(func(p *vuln.Policy) { p.Enabled = false })
	if _, err := e.pypi.Fetch(ctx, cfg, "pyyaml", "PyYAML-5.3.tar.gz"); err != nil {
		t.Fatal(err)
	}
	e.setPolicy(func(p *vuln.Policy) { p.Enabled = true })
	if err := e.gate.RescanAll(ctx, "test"); err != nil {
		t.Fatal(err)
	}
	for _, f := range e.pypi.CachedFiles("pypi", "pyyaml") {
		if pypi.VersionOf(f.Filename) == "5.3" {
			t.Fatalf("%s must not be kept", f.Filename)
		}
	}
}

func TestDistroDetection(t *testing.T) {
	cases := []struct {
		fields map[string]string
		want   string
	}{
		{map[string]string{"Origin": "Ubuntu", "Label": "Ubuntu", "Version": "24.04", "Codename": "noble"}, "ubuntu 24.04"},
		{map[string]string{"Origin": "Ubuntu", "Label": "Ubuntu", "Suite": "jammy-security", "Version": "22.04"}, "ubuntu 22.04"},
		{map[string]string{"Origin": "Ubuntu", "Label": "Ubuntu", "Codename": "focal"}, "ubuntu 20.04"},
		{map[string]string{"Origin": "Debian", "Label": "Debian-Security", "Codename": "bookworm-security"}, "debian 12"},
		{map[string]string{"Origin": "Debian", "Label": "Debian", "Version": "12.8", "Codename": "bookworm"}, "debian 12"},
		{map[string]string{"Origin": "NVIDIA", "Label": "NVIDIA CUDA"}, ""},
		// A PPA is built for Ubuntu but has no advisories of its own.
		{map[string]string{"Origin": "LP-PPA-graphics-drivers", "Label": "Proprietary GPU Drivers", "Codename": "noble"}, ""},
		{map[string]string{}, ""},
	}
	for _, c := range cases {
		got := distroOf(c.fields).String()
		if got != c.want {
			t.Errorf("%v: got %q, want %q", c.fields, got, c.want)
		}
	}
}

func TestHostedUploadsAreReviewed(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	put := func(name string, data []byte) string {
		e.up.put("uploads/"+name, data)
		m, err := e.apt.FetchToCache(ctx, remote.Config{Name: "scratch", URL: e.url}, "uploads/"+name, "")
		if err != nil {
			t.Fatal(err)
		}
		return m.Hash
	}
	bad := buildDeb(t, "tool", "1.0", map[string]string{"usr/share/modules.txt": "example.com/badlib@1.0.0\n"})
	good := buildDeb(t, "tool", "1.1", map[string]string{"usr/share/modules.txt": "example.com/badlib@1.0.1\n"})
	err := e.gate.ReviewUpload(ctx, "internal", "tool_1.0_amd64.deb", put("bad.deb", bad), int64(len(bad)))
	if be := blockedErr(t, err); be.Pending || !strings.Contains(be.Reason, "CVE-2026-0005") {
		t.Fatalf("upload with a vulnerable library should be refused: %+v", be)
	}
	if err := e.gate.ReviewUpload(ctx, "internal", "tool_1.1_amd64.deb", put("good.deb", good), int64(len(good))); err != nil {
		t.Fatalf("clean upload: %v", err)
	}
	// Something that is not a package cannot be inspected, so it is refused.
	junk := []byte("this is not a deb")
	err = e.gate.ReviewUpload(ctx, "internal", "junk_1_amd64.deb", put("junk.deb", junk), int64(len(junk)))
	if be := blockedErr(t, err); be.Pending || !strings.Contains(be.Reason, "cannot be inspected") {
		t.Fatalf("uninspectable upload: %+v", be)
	}
	// Over a configured size limit it cannot be inspected either.
	// (A package reviewed before keeps its verdict, so this is a new one.)
	big := buildDeb(t, "bigtool", "1.0", map[string]string{"usr/share/modules.txt": "example.com/badlib@1.0.0\n"})
	e.setPolicy(func(p *vuln.Policy) { p.MaxContentBytes = 10 })
	err = e.gate.ReviewUpload(ctx, "internal", "bigtool_1.0_amd64.deb", put("big.deb", big), int64(len(big)))
	if be := blockedErr(t, err); be.Pending || !strings.Contains(be.Reason, "larger than the content scan limit") {
		t.Fatalf("a package too large to inspect is refused, not served unscanned: %+v", be)
	}
	// With the scanners gone there is no verdict at all.
	e.setPolicy(func(p *vuln.Policy) { p.MaxContentBytes = 0 })
	e.trivy.Missing = true
	if _, err := e.gate.Engine().UpdateDBs(ctx); err != nil {
		t.Log(err)
	}
	err = e.gate.ReviewUpload(ctx, "internal", "tool_1.1_amd64.deb", put("good.deb", good), int64(len(good)))
	if be := blockedErr(t, err); !be.Pending {
		t.Fatalf("no scanner, no verdict: %+v", be)
	}
	// Exempting the hosted repository switches the check off for it.
	e.setPolicy(func(p *vuln.Policy) { p.ExemptRemotes = []string{"hosted-internal"} })
	if err := e.gate.ReviewUpload(ctx, "internal", "tool_1.0_amd64.deb", put("bad.deb", bad), int64(len(bad))); err != nil {
		t.Fatalf("exempt hosted repository: %v", err)
	}
}

func TestOfflineRemotesAreGatedAndDatabasesTravel(t *testing.T) {
	e := newEnv(t)
	e.publishUbuntu()
	ctx := context.Background()
	// With the gate off a mirror fills up unchecked, as an imported
	// offline mirror arrives on an air-gapped instance.
	e.setPolicy(func(p *vuln.Policy) { p.Enabled = false })
	cfg := e.remote(remote.Config{Name: "ubuntu", Type: remote.TypeAPT, Mirror: &remote.APTMirror{Suites: []string{"noble", "noble-security"}, Architectures: []string{"amd64"}}})
	if _, err := e.apt.Mirror(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	cfg.Offline = true
	if _, err := e.rs.Update(cfg.Name, cfg); err != nil {
		t.Fatal(err)
	}
	e.setPolicy(func(p *vuln.Policy) { p.Enabled = true })
	// Not reviewed yet: nothing is served.
	_, _, err := e.get(cfg, curl)
	if be := blockedErr(t, err); !be.Pending {
		t.Fatalf("an unreviewed offline mirror serves nothing: %+v", be)
	}
	before := e.up.hit(sslNew)
	if err := e.gate.RescanAll(ctx, "test"); err != nil {
		t.Fatal(err)
	}
	if run := e.gate.Run(); run.Purged != 2 {
		t.Fatalf("the two refused packages should be purged from the offline mirror: %+v", run)
	}
	if _, _, err := e.get(cfg, sslOld); !errors.Is(err, apt.ErrBlocked) {
		t.Fatalf("refused on the offline side too: %v", err)
	}
	if code, _, err := e.get(cfg, sslNew); err != nil || code != 200 {
		t.Fatalf("held and allowed: %d %v", code, err)
	}
	if e.up.hit(sslNew) != before {
		t.Fatal("an offline remote never contacts the upstream")
	}

	// Scanner databases: exported as files, installed on the other side.
	dbFile := filepath.Join(e.dir, "vuln", "grype", "db", "6", "vulnerability.db")
	os.MkdirAll(filepath.Dir(dbFile), 0o755)
	os.WriteFile(dbFile, []byte("db-bytes"), 0o600)
	os.WriteFile(filepath.Join(filepath.Dir(dbFile), "last_update_check"), []byte("x"), 0o600)
	files, err := e.gate.ExportFiles(ctx)
	if err != nil || len(files) != 1 || files["grype/db/6/vulnerability.db"] != dbFile {
		t.Fatalf("export files: %v %v", files, err)
	}
	other := newEnv(t)
	open := func(string) (io.ReadCloser, error) { return os.Open(dbFile) }
	if err := other.gate.ImportFiles(ctx, []transfer.ExtraFile{{Path: "grype/db/6/vulnerability.db", Hash: "h"}}, open); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(filepath.Join(other.dir, "vuln", "grype", "db", "6", "vulnerability.db")); string(data) != "db-bytes" {
		t.Fatalf("database not installed: %q", data)
	}
	if err := other.gate.ImportFiles(ctx, []transfer.ExtraFile{{Path: "../policy.json", Hash: "h"}}, open); err == nil {
		t.Fatal("a bundle must not write outside the database directories")
	}
}

func TestHostedRepositoriesAreRechecked(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	blobs, err := cas.New(filepath.Join(e.dir, "cas"))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := apt.LoadOrCreateSigner(filepath.Join(e.dir, "apt"), "Test", "apt@test.local")
	if err != nil {
		t.Fatal(err)
	}
	svc, err := apt.New(filepath.Join(e.dir, "apt", "repos"), blobs, signer, "Test")
	if err != nil {
		t.Fatal(err)
	}
	svc.SetUploadCheck(e.gate.ReviewUpload)
	e.gate.SetHosted(svc)
	if _, err := svc.Create("internal", "", false); err != nil {
		t.Fatal(err)
	}
	bad := buildDeb(t, "tool", "1.0", map[string]string{"usr/share/modules.txt": "example.com/badlib@1.0.0\n"})
	good := buildDeb(t, "tool", "1.1", map[string]string{"usr/share/modules.txt": "example.com/badlib@1.0.1\n"})
	// Uploaded while the gate was off (or before the advisory existed).
	e.setPolicy(func(p *vuln.Policy) { p.Enabled = false })
	for _, data := range [][]byte{bad, good} {
		if _, err := svc.AddPackage(ctx, "internal", "noble", "main", "ci", bytes.NewReader(data)); err != nil {
			t.Fatal(err)
		}
	}
	e.setPolicy(func(p *vuln.Policy) { p.Enabled = true })
	if _, err := svc.AddPackage(ctx, "internal", "noble", "main", "ci", bytes.NewReader(bad)); !errors.Is(err, apt.ErrBlocked) {
		t.Fatalf("upload should be refused now: %v", err)
	}
	if err := e.gate.RescanAll(ctx, "test"); err != nil {
		t.Fatal(err)
	}
	repo, err := svc.Get("internal")
	if err != nil {
		t.Fatal(err)
	}
	if len(repo.Packages) != 1 || repo.Packages[0].Version != "1.1" {
		t.Fatalf("the vulnerable build should be withdrawn from the hosted repository: %+v", repo.Packages)
	}
}
