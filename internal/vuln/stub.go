package vuln

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// StubComponent is a component a StubScanner sees in an inventory.
type StubComponent struct {
	Name    string
	Version string
	PURL    string
	// Source is the deb source package, when the inventory carried one.
	Source string
}

// StubFinding is a finding a StubScanner reports.
type StubFinding struct {
	ID       string
	Related  []string
	Severity string
	Fixed    string
}

// StubScanner is an in-process Scanner for tests and demonstrations: it
// reads the same CycloneDX documents the real scanners get and answers
// from Rules, so the inventory building and result mapping are exercised
// without databases.
type StubScanner struct {
	ScannerName string
	Dialect     string // "trivy" or "grype": which SBOM dialect to request
	mu          sync.Mutex
	built       time.Time
	Missing     bool
	NoDB        bool
	Fail        error
	UpdateErr   error
	// OnUpdate runs when the database is "updated".
	OnUpdate func()
	Rules    func(c StubComponent) []StubFinding
	// Inventory lists the components found under an unpacked package.
	Inventory func(dir string) []StubComponent
	Scans     int
}

// NewStubScanner creates a stub with a database dated built.
func NewStubScanner(name string, built time.Time, rules func(c StubComponent) []StubFinding) *StubScanner {
	return &StubScanner{ScannerName: name, Dialect: name, built: built, Rules: rules}
}

// SetBuilt changes the database date, as a database update would.
func (s *StubScanner) SetBuilt(t time.Time) {
	s.mu.Lock()
	s.built = t
	s.mu.Unlock()
}

func (s *StubScanner) Name() string { return s.ScannerName }

func (s *StubScanner) flavor() string {
	if s.Dialect == flavorGrype {
		return flavorGrype
	}
	return flavorTrivy
}

func (s *StubScanner) Info(context.Context) ScannerInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Missing {
		return ScannerInfo{Name: s.ScannerName, Error: "not installed"}
	}
	return ScannerInfo{Name: s.ScannerName, Available: true, Version: "stub", DBBuilt: s.built, DBReady: !s.NoDB}
}

func (s *StubScanner) UpdateDB(context.Context) error {
	if s.UpdateErr != nil {
		return s.UpdateErr
	}
	if s.OnUpdate != nil {
		s.OnUpdate()
	}
	s.mu.Lock()
	s.NoDB = false
	s.mu.Unlock()
	return nil
}

func (s *StubScanner) ScanSBOM(_ context.Context, sbomPath string, min Severity) ([]rawFinding, error) {
	if s.Fail != nil {
		return nil, s.Fail
	}
	s.mu.Lock()
	s.Scans++
	s.mu.Unlock()
	data, err := os.ReadFile(sbomPath)
	if err != nil {
		return nil, err
	}
	var doc cdxBOM
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var out []rawFinding
	for _, c := range doc.Components {
		if c.PURL == "" || s.Rules == nil {
			continue
		}
		sc := StubComponent{Name: c.Name, Version: c.Version, PURL: c.PURL}
		for _, p := range c.Properties {
			if p.Name == "aquasecurity:trivy:SrcName" {
				sc.Source = p.Value
			}
		}
		if i := strings.Index(c.PURL, "upstream="); i >= 0 {
			sc.Source = strings.SplitN(strings.SplitN(c.PURL[i+len("upstream="):], "&", 2)[0], "%40", 2)[0]
		}
		for _, f := range s.Rules(sc) {
			rf := rawFinding{Key: c.BOMRef, ID: f.ID, Related: f.Related, Severity: ParseSeverity(f.Severity), Scanner: s.ScannerName}
			if rf.Severity < min {
				continue
			}
			if f.Fixed != "" {
				rf.Fixed, rf.FixState = []string{f.Fixed}, "fixed"
			} else {
				rf.FixState = "not-fixed"
			}
			out = append(out, rf)
		}
	}
	return out, nil
}

func (s *StubScanner) Catalog(_ context.Context, dir, outPath string) error {
	if s.Inventory == nil {
		return errors.New("stub has no inventory function")
	}
	bom := cdxBOM{BOMFormat: "CycloneDX", SpecVersion: "1.5", Version: 1}
	bom.Metadata.Component = cdxComponent{BOMRef: "root", Type: "application", Name: filepath.Base(dir)}
	for i, c := range s.Inventory(dir) {
		bom.Components = append(bom.Components, cdxComponent{BOMRef: "c" + string(rune('a'+i)), Type: "library", Name: c.Name, Version: c.Version, PURL: c.PURL})
	}
	data, _ := json.Marshal(bom)
	return os.WriteFile(outPath, data, 0o600)
}
