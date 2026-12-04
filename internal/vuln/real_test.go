package vuln

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestRealScanners runs the installed scanners against known-vulnerable
// packages. It needs network access for the databases, so it only runs
// when LADON_REAL_SCANNERS names a directory to keep them in.
func TestRealScanners(t *testing.T) {
	dir := os.Getenv("LADON_REAL_SCANNERS")
	if dir == "" {
		t.Skip("set LADON_REAL_SCANNERS=<cache dir> to run")
	}
	ps, err := NewPolicyStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pol := DefaultPolicy()
	pol.Enabled = true
	pol.Scanners = nil
	var scanners []Scanner
	for _, name := range []string{"trivy", "grype"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Logf("%s not installed, skipping it", name)
			continue
		}
		pol.Scanners = append(pol.Scanners, name)
		if name == "trivy" {
			scanners = append(scanners, NewTrivy("", dir+"/trivy"))
		} else {
			scanners = append(scanners, NewGrype("", dir+"/grype"))
		}
	}
	if len(scanners) == 0 {
		t.Skip("no scanner installed")
	}
	if _, err := ps.Put(pol, "test"); err != nil {
		t.Fatal(err)
	}
	e := NewEngine(dir, ps, scanners...)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	if st := e.Status(ctx); !st.Ready {
		t.Logf("not ready (%s); updating databases", st.Problem)
		if _, err := e.UpdateDBs(ctx); err != nil {
			t.Fatal(err)
		}
	}
	st := e.Status(ctx)
	t.Logf("status: %+v", st)
	if !st.Ready {
		t.Fatalf("still not ready: %s", st.Problem)
	}
	deb, err := e.Scan(ctx, Request{Ecosystem: EcoDeb, Distro: &Distro{ID: "ubuntu", Version: "22.04"}, Packages: []Package{
		{Key: "ssl", Name: "libssl3", Version: "3.0.2-0ubuntu1", Arch: "amd64", SrcName: "openssl"},
		{Key: "vim", Name: "vim", Version: "2:8.2.3995-1ubuntu2", Arch: "amd64"},
		{Key: "sudo", Name: "sudo", Version: "1.9.9-1ubuntu2", Arch: "amd64"},
		{Key: "clean", Name: "ladon-no-such-package", Version: "1.0", Arch: "amd64"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	for k, fs := range deb.Findings {
		blocking := pol.Blocking(EcoDeb, k, fs)
		t.Logf("%s: %d findings, %d blocking", k, len(fs), len(blocking))
		for _, f := range blocking {
			t.Logf("   %s %s fixed=%s state=%s by %s", f.ID, f.Severity, f.FixedVersion, f.FixState, strings.Join(f.Scanners, "+"))
		}
	}
	if len(pol.Blocking(EcoDeb, "libssl3", deb.Findings["ssl"])) == 0 {
		t.Fatal("libssl3 3.0.2-0ubuntu1 on jammy should be blocked")
	}
	if len(deb.Findings["clean"]) != 0 {
		t.Fatal("unknown package should have no findings")
	}
	if len(deb.Findings["vim"]) == 0 {
		t.Fatal("epoch version should still match")
	}
	py, err := e.Scan(ctx, Request{Ecosystem: EcoPyPI, Packages: []Package{
		{Key: "5.3", Name: "PyYAML", Version: "5.3"}, {Key: "6.0.2", Name: "PyYAML", Version: "6.0.2"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	for k, fs := range py.Findings {
		for _, f := range fs {
			t.Logf("pyyaml %s: %s %s fixed=%s aliases=%v by %s", k, f.ID, f.Severity, f.FixedVersion, f.Aliases, strings.Join(f.Scanners, "+"))
		}
	}
	if len(pol.Blocking(EcoPyPI, "pyyaml", py.Findings["5.3"])) == 0 || len(py.Findings["6.0.2"]) != 0 {
		t.Fatalf("pyyaml 5.3 should be blocked and 6.0.2 clean: %+v", py.Findings)
	}
}
