package vuln

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Catalog inventories the software under dir (an unpacked package) with
// the first enabled scanner and writes a CycloneDX document to outPath.
// It returns how many components carry a package URL, the only ones a
// scanner can match.
func (e *Engine) Catalog(ctx context.Context, dir, outPath string) (int, error) {
	scanners := e.enabled()
	infos := e.info(ctx, false)
	var lastErr error = fmt.Errorf("%w: no scanner installed", ErrUnavailable)
	for _, s := range scanners {
		if !infos[s.Name()].Available {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
		err := s.Catalog(cctx, dir, outPath)
		cancel()
		if err != nil {
			lastErr = fmt.Errorf("%w: %v", ErrUnavailable, err)
			continue
		}
		if err := normaliseDoc(outPath); err != nil {
			lastErr = err
			continue
		}
		n, err := countComponents(outPath)
		if err != nil {
			lastErr = err
			continue
		}
		return n, nil
	}
	return 0, lastErr
}

// docSpec is the CycloneDX version inventories are kept in. Trivy
// writes a newer one than its own (and Grype's) reader accepts; the
// fields the scanners use are the same.
const docSpec = "1.5"

// normaliseDoc rewrites an inventory to docSpec in place.
func normaliseDoc(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("unreadable inventory: %w", err)
	}
	want, _ := json.Marshal(docSpec)
	if string(doc["specVersion"]) == string(want) {
		return nil
	}
	doc["specVersion"] = want
	delete(doc, "$schema")
	out, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	return os.WriteFile(path, out, 0o600)
}

type cdxDoc struct {
	Components []struct {
		BOMRef  string `json:"bom-ref"`
		Name    string `json:"name"`
		Version string `json:"version"`
		PURL    string `json:"purl"`
	} `json:"components"`
}

func readDoc(path string) (*cdxDoc, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var d cdxDoc
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, fmt.Errorf("unreadable inventory: %w", err)
	}
	return &d, nil
}

func countComponents(path string) (int, error) {
	d, err := readDoc(path)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, c := range d.Components {
		if c.PURL != "" {
			n++
		}
	}
	return n, nil
}

// ScanDocument scans a CycloneDX inventory (as written by Catalog) with
// every enabled scanner and returns the merged findings, each naming the
// component it is about.
func (e *Engine) ScanDocument(ctx context.Context, docPath string, min Severity) ([]Finding, string, error) {
	scanners, infos, err := e.ready(ctx)
	if err != nil {
		return nil, "", err
	}
	stamp := stampOf(infos, e.Policy().Scanners)
	if err := normaliseDoc(docPath); err != nil {
		return nil, "", err
	}
	doc, err := readDoc(docPath)
	if err != nil {
		return nil, "", err
	}
	label := map[string]string{}
	installed := map[string]string{}
	for _, c := range doc.Components {
		if c.BOMRef == "" {
			continue
		}
		label[c.BOMRef] = strings.TrimSpace(c.Name + " " + c.Version)
		installed[c.BOMRef] = c.Version
	}
	e.runMu.Lock()
	defer e.runMu.Unlock()
	var mu sync.Mutex
	var raw []rawFinding
	var firstErr error
	var wg sync.WaitGroup
	for _, s := range scanners {
		wg.Add(1)
		go func(s Scanner) {
			defer wg.Done()
			sctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
			defer cancel()
			found, err := s.ScanSBOM(sctx, docPath, min)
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
		return nil, "", fmt.Errorf("%w: %v", ErrUnavailable, firstErr)
	}
	var out []Finding
	for ref, list := range merge(raw, installed, LooseCompare) {
		for _, f := range list {
			f.Component = label[ref]
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if a, b := out[i].Sev(), out[j].Sev(); a != b {
			return a > b
		}
		if out[i].Component != out[j].Component {
			return out[i].Component < out[j].Component
		}
		return out[i].ID < out[j].ID
	})
	return out, stamp, nil
}

// LooseCompare orders version strings of unknown ecosystems: runs of
// digits compare numerically, everything else as text. It is used where
// a package bundles libraries from several ecosystems.
func LooseCompare(a, b string) int {
	a, b = strings.TrimPrefix(a, "v"), strings.TrimPrefix(b, "v")
	for a != "" || b != "" {
		da, ra := leadingRun(a)
		db, rb := leadingRun(b)
		na, errA := strconv.ParseUint(da, 10, 64)
		nb, errB := strconv.ParseUint(db, 10, 64)
		switch {
		case errA == nil && errB == nil:
			if na != nb {
				if na < nb {
					return -1
				}
				return 1
			}
		case da != db:
			// A missing segment sorts before a number ("1.0" < "1.0.1")
			// but after a pre-release tag ("1.0" > "1.0-rc1").
			if da == "" {
				if errB == nil {
					return -1
				}
				return 1
			}
			if db == "" {
				if errA == nil {
					return 1
				}
				return -1
			}
			if errA == nil {
				return 1 // a number sorts after text
			}
			if errB == nil {
				return -1
			}
			return strings.Compare(da, db)
		}
		a, b = ra, rb
	}
	return 0
}

// leadingRun splits off the first run of digits or of non-digits,
// dropping one separator.
func leadingRun(s string) (run, rest string) {
	s = strings.TrimLeft(s, ".-_+")
	if s == "" {
		return "", ""
	}
	digit := s[0] >= '0' && s[0] <= '9'
	i := 0
	for i < len(s) && (s[i] >= '0' && s[i] <= '9') == digit && !strings.ContainsRune(".-_+", rune(s[i])) {
		i++
	}
	return s[:i], s[i:]
}
