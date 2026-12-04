package vuln

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// ScannerInfo describes an installed scanner and its database.
type ScannerInfo struct {
	Name      string    `json:"name"`
	Path      string    `json:"path,omitempty"`
	Available bool      `json:"available"`
	Version   string    `json:"version,omitempty"`
	DBBuilt   time.Time `json:"dbBuilt,omitzero"`
	DBReady   bool      `json:"dbReady"`
	Error     string    `json:"error,omitempty"`
}

// Scanner is one vulnerability scanner driven through its CLI.
type Scanner interface {
	Name() string
	Info(ctx context.Context) ScannerInfo
	// UpdateDB downloads or refreshes the vulnerability database.
	UpdateDB(ctx context.Context) error
	// ScanSBOM scans a CycloneDX document written in this scanner's
	// dialect and reports findings at or above min, keyed by component
	// bom-ref. Lower severities are dropped as early as possible: a
	// kernel alone matches thousands of medium advisories.
	ScanSBOM(ctx context.Context, sbomPath string, min Severity) ([]rawFinding, error)
	// Catalog writes a CycloneDX inventory of the software found under
	// dir (an unpacked package) to outPath.
	Catalog(ctx context.Context, dir, outPath string) error
	flavor() string
}

// ErrScannerMissing means the scanner binary is not installed.
var ErrScannerMissing = errors.New("scanner is not installed")

type cli struct {
	name    string
	bin     string // configured path or bare name
	workDir string // cache, home and temp files
	extra   []string
}

func (c *cli) path() (string, error) {
	p, err := exec.LookPath(c.bin)
	if err != nil {
		return "", fmt.Errorf("%s: %w", c.name, ErrScannerMissing)
	}
	return p, nil
}

func (c *cli) env() []string {
	home := filepath.Join(c.workDir, "home")
	tmp := filepath.Join(c.workDir, "tmp")
	_ = os.MkdirAll(home, 0o755)
	_ = os.MkdirAll(tmp, 0o755)
	env := os.Environ()
	// The runtime image has no home directory or writable /tmp for the
	// service user; keep everything under the data directory.
	env = append(env, "HOME="+home, "XDG_CACHE_HOME="+filepath.Join(home, ".cache"), "XDG_CONFIG_HOME="+filepath.Join(home, ".config"), "TMPDIR="+tmp, "NO_COLOR=1")
	return append(env, c.extra...)
}

// run executes the scanner and returns stdout; stderr is folded into the error.
func (c *cli) run(ctx context.Context, args ...string) ([]byte, error) {
	p, err := c.path()
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, p, args...)
	cmd.Env = c.env()
	cmd.Dir = c.workDir
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	cmd.WaitDelay = 10 * time.Second
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if len(msg) > 600 {
			msg = msg[len(msg)-600:]
		}
		if ctx.Err() != nil {
			return nil, fmt.Errorf("%s: %w", c.name, ctx.Err())
		}
		return nil, fmt.Errorf("%s %s: %v: %s", c.name, args[0], err, msg)
	}
	return out.Bytes(), nil
}

// ---- Trivy -----------------------------------------------------------------

type trivy struct{ cli }

// NewTrivy drives the trivy binary; its cache lives in workDir.
func NewTrivy(bin, workDir string) Scanner {
	if bin == "" {
		bin = "trivy"
	}
	_ = os.MkdirAll(workDir, 0o755)
	return &trivy{cli{name: "trivy", bin: bin, workDir: workDir}}
}

func (t *trivy) Name() string   { return "trivy" }
func (t *trivy) flavor() string { return flavorTrivy }
func (t *trivy) cache() string  { return filepath.Join(t.workDir, "cache") }

func (t *trivy) Info(ctx context.Context) ScannerInfo {
	info := ScannerInfo{Name: "trivy"}
	p, err := t.path()
	if err != nil {
		info.Error = "not installed"
		return info
	}
	info.Path, info.Available = p, true
	out, err := t.run(ctx, "--version", "--format", "json", "--cache-dir", t.cache())
	if err != nil {
		info.Error = err.Error()
		return info
	}
	var v struct {
		Version         string
		VulnerabilityDB *struct {
			UpdatedAt time.Time
		}
	}
	if err := json.Unmarshal(out, &v); err != nil {
		info.Error = "unreadable version output"
		return info
	}
	info.Version = v.Version
	if v.VulnerabilityDB != nil && !v.VulnerabilityDB.UpdatedAt.IsZero() {
		info.DBBuilt, info.DBReady = v.VulnerabilityDB.UpdatedAt.UTC(), true
	}
	return info
}

func (t *trivy) UpdateDB(ctx context.Context) error {
	_, err := t.run(ctx, "image", "--download-db-only", "--cache-dir", t.cache(), "--quiet")
	return err
}

func (t *trivy) ScanSBOM(ctx context.Context, sbomPath string, min Severity) ([]rawFinding, error) {
	outPath := sbomPath + ".trivy.json"
	defer os.Remove(outPath)
	levels := []string{}
	for _, s := range []Severity{SevLow, SevMedium, SevHigh, SevCritical} {
		if s >= min {
			levels = append(levels, strings.ToUpper(s.String()))
		}
	}
	_, err := t.run(ctx, "sbom", "--cache-dir", t.cache(), "--skip-db-update", "--skip-java-db-update", "--offline-scan",
		"--scanners", "vuln", "--severity", strings.Join(levels, ","), "--format", "json", "--quiet", "--output", outPath, sbomPath)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(outPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var rep struct {
		Results []struct {
			Vulnerabilities []struct {
				VulnerabilityID string
				PkgIdentifier   struct{ BOMRef string }
				FixedVersion    string
				Status          string
				Severity        string
			}
		}
	}
	if err := json.NewDecoder(f).Decode(&rep); err != nil {
		return nil, fmt.Errorf("trivy: unreadable report: %w", err)
	}
	var out []rawFinding
	for _, r := range rep.Results {
		for _, v := range r.Vulnerabilities {
			if v.PkgIdentifier.BOMRef == "" {
				continue
			}
			rf := rawFinding{Key: v.PkgIdentifier.BOMRef, ID: v.VulnerabilityID, Severity: ParseSeverity(v.Severity), FixState: v.Status, Scanner: "trivy"}
			// Trivy lists alternatives as "1.2.3, 2.0.1".
			for _, fv := range strings.Split(v.FixedVersion, ",") {
				if fv = strings.TrimSpace(fv); fv != "" {
					rf.Fixed = append(rf.Fixed, fv)
				}
			}
			out = append(out, rf)
		}
	}
	return out, nil
}

func (t *trivy) Catalog(ctx context.Context, dir, outPath string) error {
	_, err := t.run(ctx, "rootfs", "--cache-dir", t.cache(), "--skip-db-update", "--skip-java-db-update", "--offline-scan",
		"--format", "cyclonedx", "--quiet", "--output", outPath, dir)
	return err
}

// ---- Grype -----------------------------------------------------------------

type grype struct{ cli }

// NewGrype drives the grype binary; its database lives in workDir.
func NewGrype(bin, workDir string) Scanner {
	if bin == "" {
		bin = "grype"
	}
	_ = os.MkdirAll(workDir, 0o755)
	g := &grype{cli{name: "grype", bin: bin, workDir: workDir}}
	g.extra = []string{
		"GRYPE_DB_CACHE_DIR=" + filepath.Join(workDir, "db"),
		"GRYPE_CHECK_FOR_APP_UPDATE=false",
		// The database is refreshed on our schedule, and an old one must
		// keep working where there is no route to the update server.
		"GRYPE_DB_AUTO_UPDATE=false",
		"GRYPE_DB_VALIDATE_AGE=false",
	}
	return g
}

func (g *grype) Name() string   { return "grype" }
func (g *grype) flavor() string { return flavorGrype }

func (g *grype) Info(ctx context.Context) ScannerInfo {
	info := ScannerInfo{Name: "grype"}
	p, err := g.path()
	if err != nil {
		info.Error = "not installed"
		return info
	}
	info.Path, info.Available = p, true
	if out, err := g.run(ctx, "version", "-o", "json"); err == nil {
		var v struct {
			Version string `json:"version"`
		}
		if json.Unmarshal(out, &v) == nil {
			info.Version = v.Version
		}
	}
	out, err := g.run(ctx, "db", "status", "-o", "json")
	if err != nil {
		// No database yet is the normal state before the first update.
		return info
	}
	var st struct {
		Built time.Time `json:"built"`
		Valid bool      `json:"valid"`
	}
	if json.Unmarshal(out, &st) == nil && st.Valid && !st.Built.IsZero() {
		info.DBBuilt, info.DBReady = st.Built.UTC(), true
	}
	return info
}

func (g *grype) UpdateDB(ctx context.Context) error {
	_, err := g.run(ctx, "db", "update")
	return err
}

func (g *grype) ScanSBOM(ctx context.Context, sbomPath string, min Severity) ([]rawFinding, error) {
	outPath := sbomPath + ".grype.json"
	defer os.Remove(outPath)
	if _, err := g.run(ctx, "sbom:"+sbomPath, "-o", "json", "--file", outPath, "-q"); err != nil {
		return nil, err
	}
	f, err := os.Open(outPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	type match struct {
		Vulnerability struct {
			ID       string `json:"id"`
			Severity string `json:"severity"`
			Fix      struct {
				Versions []string `json:"versions"`
				State    string   `json:"state"`
			} `json:"fix"`
		} `json:"vulnerability"`
		Related []struct {
			ID string `json:"id"`
		} `json:"relatedVulnerabilities"`
		Artifact struct {
			ID string `json:"id"`
		} `json:"artifact"`
	}
	// The report is large for big inventories: walk "matches" one element
	// at a time instead of holding the document in memory.
	dec := json.NewDecoder(f)
	var out []rawFinding
	if _, err := dec.Token(); err != nil { // {
		return nil, fmt.Errorf("grype: unreadable report: %w", err)
	}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("grype: unreadable report: %w", err)
		}
		if key, _ := keyTok.(string); key != "matches" {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return nil, fmt.Errorf("grype: unreadable report: %w", err)
			}
			continue
		}
		if _, err := dec.Token(); err != nil { // [
			return nil, fmt.Errorf("grype: unreadable report: %w", err)
		}
		for dec.More() {
			var m match
			if err := dec.Decode(&m); err != nil {
				return nil, fmt.Errorf("grype: unreadable report: %w", err)
			}
			sev := ParseSeverity(m.Vulnerability.Severity)
			if sev < min || m.Artifact.ID == "" {
				continue
			}
			rf := rawFinding{Key: m.Artifact.ID, ID: m.Vulnerability.ID, Severity: sev, Fixed: m.Vulnerability.Fix.Versions, FixState: m.Vulnerability.Fix.State, Scanner: "grype"}
			for _, r := range m.Related {
				rf.Related = append(rf.Related, r.ID)
			}
			out = append(out, rf)
		}
		if _, err := dec.Token(); err != nil { // ]
			return nil, fmt.Errorf("grype: unreadable report: %w", err)
		}
	}
	return out, nil
}

func (g *grype) Catalog(ctx context.Context, dir, outPath string) error {
	_, err := g.run(ctx, "dir:"+dir, "-o", "cyclonedx-json", "--file", outPath, "-q")
	return err
}
