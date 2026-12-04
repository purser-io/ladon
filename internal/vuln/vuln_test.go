package vuln

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestMergeAcrossScanners(t *testing.T) {
	raw := []rawFinding{
		{Key: "a", ID: "CVE-1", Severity: SevMedium, Fixed: []string{"1.2", "2.1"}, FixState: "fixed", Scanner: "trivy"},
		{Key: "a", ID: "GHSA-x", Related: []string{"CVE-1"}, Severity: SevHigh, Fixed: []string{"1.3"}, FixState: "fixed", Scanner: "grype"},
		{Key: "a", ID: "CVE-2", Severity: SevCritical, FixState: "not-fixed", Scanner: "grype"},
		{Key: "a", ID: "CVE-3", Severity: SevHigh, Fixed: []string{"0.9"}, FixState: "fixed", Scanner: "trivy"},
		{Key: "b", ID: "CVE-1", Severity: SevLow, Scanner: "trivy"},
	}
	got := merge(raw, map[string]string{"a": "1.0", "b": "1.0"}, LooseCompare)
	a := got["a"]
	if len(a) != 3 || a[0].ID != "CVE-2" || a[0].FixState != "not-fixed" || a[0].FixedVersion != "" {
		t.Fatalf("most severe first, unfixed kept as such: %+v", a)
	}
	var one, three Finding
	for _, f := range a {
		switch f.ID {
		case "CVE-1":
			one = f
		case "CVE-3":
			three = f
		}
	}
	// Severity is the higher of the two; the fix is the higher of each
	// scanner's lowest applicable version; the GHSA id becomes an alias.
	if one.Severity != "high" || one.FixedVersion != "1.3" || strings.Join(one.Scanners, ",") != "grype,trivy" || len(one.Aliases) != 1 || one.Aliases[0] != "GHSA-x" {
		t.Fatalf("merged finding: %+v", one)
	}
	// A "fix" at or below the installed version is nothing to point to.
	if three.FixedVersion != "" || three.FixState != "unknown" {
		t.Fatalf("stale fix version: %+v", three)
	}
}

func TestPolicyBlocking(t *testing.T) {
	p := DefaultPolicy()
	p.Enabled = true
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	fs := []Finding{
		{ID: "CVE-1", Severity: "critical"},
		{ID: "CVE-2", Severity: "high", FixedVersion: "2.0", Aliases: []string{"GHSA-a"}},
		{ID: "CVE-3", Severity: "medium", FixedVersion: "2.0"},
	}
	if b := p.Blocking(EcoDeb, "openssl", fs); len(b) != 2 {
		t.Fatalf("critical and high block, with or without a fix: %+v", b)
	}
	p.IgnoreUnfixed = true
	if b := p.Blocking(EcoDeb, "openssl", fs); len(b) != 1 || b[0].ID != "CVE-2" {
		t.Fatalf("ignoreUnfixed: %+v", b)
	}
	p.AllowIDs = []string{"ghsa-a"}
	if b := p.Blocking(EcoDeb, "openssl", fs); len(b) != 0 {
		t.Fatalf("allow-listing by alias: %+v", b)
	}
	p.IgnoreUnfixed, p.AllowIDs = false, nil
	p.AllowPackages = []string{"deb:openssl"}
	if b := p.Blocking(EcoDeb, "OpenSSL", fs); len(b) != 0 {
		t.Fatal("allow-listed package")
	}
	if b := p.Blocking(EcoPyPI, "openssl", fs); len(b) != 2 {
		t.Fatal("the allow-list entry names the deb ecosystem only")
	}
	p.Severities = []string{"low"}
	if err := p.Validate(); err == nil {
		t.Fatal("low cannot be gated")
	}
	if d := DefaultPolicy(); !d.Enabled || !d.Enforcing() || d.IgnoreUnfixed || d.FailOpen || strings.Join(d.Severities, ",") != "critical,high" || len(d.Scanners) != 2 {
		t.Fatalf("the gate ships on and strict: %+v", d)
	}
	q := DefaultPolicy()
	q.Enabled, q.ExemptRemotes = true, []string{"lab"}
	if q.Active("lab") || !q.Active("ubuntu") {
		t.Fatal("exempt remotes")
	}
}

func TestPolicyStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s, err := NewPolicyStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Get().Enabled {
		t.Fatal("a new installation starts with the gate on")
	}
	off := DefaultPolicy()
	off.Enabled = false
	if alt, _ := NewPolicyStoreWith(t.TempDir(), off); alt.Get().Enabled {
		t.Fatal("the initial policy can be given")
	}
	p := s.Get()
	p.Enabled, p.Severities = true, []string{"High", "critical", "high"}
	saved, err := s.Put(p, "admin")
	if err != nil || strings.Join(saved.Severities, ",") != "critical,high" || saved.UpdatedBy != "admin" {
		t.Fatalf("put: %+v %v", saved, err)
	}
	again, err := NewPolicyStore(dir)
	if err != nil || !again.Get().Enabled {
		t.Fatalf("reload: %v", err)
	}
	p.Scanners = []string{"snyk"}
	if _, err := s.Put(p, "admin"); err == nil {
		t.Fatal("unknown scanner accepted")
	}
}

func TestSBOMDialects(t *testing.T) {
	d := &Distro{ID: "ubuntu", Version: "22.04"}
	pkgs := []Package{{Key: "k", Name: "vim", Version: "2:8.2.3995-1ubuntu2", Arch: "amd64", SrcName: "vim-src", SrcVersion: "2:8.2.3995-1ubuntu2"}, {Key: "l", Name: "libstdc++6", Version: "12.3.0-1ubuntu1~22.04", Arch: "amd64"}}
	purls := func(flavor string) []string {
		data, err := buildSBOM(flavor, EcoDeb, d, pkgs)
		if err != nil {
			t.Fatal(err)
		}
		var bom cdxBOM
		if err := json.Unmarshal(data, &bom); err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, c := range bom.Components {
			if c.PURL != "" {
				out = append(out, c.PURL)
			}
		}
		if bom.Components[0].Type != "operating-system" || bom.Components[0].Version != "22.04" {
			t.Fatalf("%s: the OS component tells the scanner which advisories apply", flavor)
		}
		return out
	}
	tr, gr := purls(flavorTrivy), purls(flavorGrype)
	if tr[0] != "pkg:deb/ubuntu/vim@8.2.3995-1ubuntu2?arch=amd64&distro=ubuntu-22.04&epoch=2" {
		t.Fatalf("trivy takes the epoch as a qualifier: %s", tr[0])
	}
	if gr[0] != "pkg:deb/ubuntu/vim@2%3A8.2.3995-1ubuntu2?arch=amd64&distro=ubuntu-22.04&upstream=vim-src" {
		t.Fatalf("grype takes the epoch in the version and the source as upstream: %s", gr[0])
	}
	if !strings.Contains(tr[1], "libstdc++6@12.3.0-1ubuntu1~22.04") {
		t.Fatalf("plus and tilde stay literal: %s", tr[1])
	}
	data, _ := buildSBOM(flavorGrype, EcoPyPI, nil, []Package{{Key: "v", Name: "Flask_SQLAlchemy", Version: "3.0"}})
	if !strings.Contains(string(data), "pkg:pypi/flask-sqlalchemy@3.0") {
		t.Fatalf("pypi names are normalised: %s", data)
	}
}

func TestLooseCompare(t *testing.T) {
	order := []string{"0.9", "1.0-rc1", "1.0", "1.0.1", "1.2", "1.10", "v2.0.0"}
	for i := range order {
		for j := range order {
			got := LooseCompare(order[i], order[j])
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got != want {
				t.Errorf("LooseCompare(%q, %q) = %d, want %d", order[i], order[j], got, want)
			}
		}
	}
}

func TestEngineNeedsEveryEnabledScanner(t *testing.T) {
	built := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	rules := func(c StubComponent) []StubFinding {
		if c.Name == "bad" {
			return []StubFinding{{ID: "CVE-9", Severity: "high", Fixed: "2"}}
		}
		return nil
	}
	tr, gr := NewStubScanner("trivy", built, rules), NewStubScanner("grype", built, nil)
	ps, _ := NewPolicyStore(t.TempDir())
	p := DefaultPolicy()
	p.Enabled = true
	ps.Put(p, "t")
	e := NewEngine(t.TempDir(), ps, tr, gr)
	e.chunk = 2 // force several batches
	ctx := context.Background()
	req := Request{Ecosystem: EcoPyPI, Compare: LooseCompare}
	for _, n := range []string{"ok1", "bad", "ok2", "ok3", "ok4"} {
		req.Packages = append(req.Packages, Package{Key: n, Name: n, Version: "1"})
	}
	res, err := e.Scan(ctx, req)
	if err != nil || len(res.Findings) != 1 || res.Findings["bad"][0].FixedVersion != "2" || tr.Scans != 3 {
		t.Fatalf("scan: %+v err=%v batches=%d", res, err, tr.Scans)
	}
	if !strings.Contains(res.Stamp, "trivy@2026-01-01") || !strings.Contains(res.Stamp, "grype@") {
		t.Fatalf("stamp: %s", res.Stamp)
	}
	// One scanner failing, missing or without a database: no verdict.
	gr.Fail = errors.New("boom")
	if _, err := e.Scan(ctx, req); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a failing scanner must fail the scan: %v", err)
	}
	gr.Fail = nil
	gr.Missing = true
	e.info(ctx, true)
	if _, err := e.Scan(ctx, req); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "grype is not installed") {
		t.Fatalf("missing scanner: %v", err)
	}
	if st := e.Status(ctx); st.Ready || st.Problem == "" {
		t.Fatalf("status should explain: %+v", st)
	}
	// Disabling it in the policy is the explicit way to run with one.
	p.Scanners = []string{"trivy"}
	ps.Put(p, "t")
	if _, err := e.Scan(ctx, req); err != nil {
		t.Fatalf("single scanner by policy: %v", err)
	}
}

func TestOlderBuildsInheritARefusal(t *testing.T) {
	built := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	seen := map[string]int{}
	rules := func(c StubComponent) []StubFinding {
		seen[c.Name+" "+c.Version]++
		if c.Source == "linux" && c.Version != "5.15.0-30.1" {
			return []StubFinding{{ID: "CVE-K", Severity: "high", Fixed: "5.15.0-30.1"}}
		}
		return nil
	}
	tr := NewStubScanner("trivy", built, rules)
	ps, _ := NewPolicyStore(t.TempDir())
	p := DefaultPolicy()
	p.Enabled, p.Scanners = true, []string{"trivy"}
	ps.Put(p, "t")
	e := NewEngine(t.TempDir(), ps, tr)
	req := Request{Ecosystem: EcoDeb, Distro: &Distro{ID: "ubuntu", Version: "22.04"}, Compare: LooseCompare,
		Blocks: func(fs []Finding) bool { return len(p.Blocking(EcoDeb, "", fs)) > 0 }}
	for _, v := range []string{"5.15.0-10.1", "5.15.0-20.1", "5.15.0-30.1", "5.15.0-25.1"} {
		// Two binaries per build: one scan stands for both.
		req.Packages = append(req.Packages,
			Package{Key: "image-" + v, Name: "linux-image-" + v, Version: v, SrcName: "linux"},
			Package{Key: "modules-" + v, Name: "linux-modules-" + v, Version: v, SrcName: "linux"})
	}
	req.Packages = append(req.Packages, Package{Key: "hello", Name: "hello", Version: "2.10"})
	res, err := e.Scan(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings["image-5.15.0-30.1"]) != 0 || len(res.Findings["hello"]) != 0 {
		t.Fatalf("the newest build is clean: %+v", res.Findings)
	}
	for _, v := range []string{"5.15.0-10.1", "5.15.0-20.1", "5.15.0-25.1"} {
		for _, kind := range []string{"image-", "modules-"} {
			f := res.Findings[kind+v]
			if len(f) != 1 || f[0].FixedVersion != "5.15.0-30.1" {
				t.Fatalf("%s%s should be refused with the fix to reach: %+v", kind, v, f)
			}
		}
	}
	// Newest (clean) and second newest (refused) were scanned; the two
	// older builds inherited the refusal.
	scanned := 0
	for k, n := range seen {
		if strings.HasPrefix(k, "linux-") {
			scanned += n
		}
	}
	if scanned != 2 {
		t.Fatalf("expected 2 kernel builds scanned, got %d: %v", scanned, seen)
	}
	// The same builds listed by another suite are not scanned again.
	before := tr.Scans
	if _, err := e.Scan(context.Background(), req); err != nil || tr.Scans != before {
		t.Fatalf("verdicts should be remembered for this database version: scans %d -> %d, %v", before, tr.Scans, err)
	}
}
