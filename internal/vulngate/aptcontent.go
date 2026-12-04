package vulngate

import (
	"context"
	"errors"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"time"

	"ladon/internal/apt"
	"ladon/internal/remote"
	"ladon/internal/vuln"
)

const tooLarge = "larger than the content scan limit"

// contentWorkers is how many packages are unpacked and inventoried at
// once: most of the machine, leaving room to keep serving.
var contentWorkers = min(max(runtime.NumCPU()-2, 2), 8)

// contentSlots bounds concurrent unpack-and-catalogue work.
var contentSlots = make(chan struct{}, contentWorkers)

// ReviewContent implements apt.Gate: it reviews one stored package file
// from a repository without advisories by unpacking it, cataloguing the
// software inside and scanning that inventory.
func (g *Gate) ReviewContent(ctx context.Context, cfg remote.Config, rel, hash string, size int64) error {
	pol := g.policy()
	if !pol.ContentScan {
		return nil
	}
	st := g.aptStateFor(cfg)
	stamp := g.engine.Stamp(ctx)
	pk := policyKey(pol)
	st.mu.Lock()
	rec := st.Content[hash]
	st.mu.Unlock()
	if rec == nil || rec.Stamp != stamp || rec.PolicyKey != pk {
		fresh, err := g.reviewBlob(ctx, pol, rel, hash, size)
		var bad *uninspectable
		if errors.As(err, &bad) {
			// Not a verdict that will change by waiting: the file itself
			// cannot be looked into.
			name, version := pkgOfRel(rel)
			msg := "vulnerability gate: " + path.Base(rel) + " " + bad.why + " and cannot be inspected"
			g.emit(Event{Action: "refused", Remote: cfg.Name, Type: "apt", Package: name, Version: version, Path: rel, Reason: msg, Reported: !pol.Enforcing()})
			if pol.Enforcing() {
				return &apt.BlockedError{Reason: msg}
			}
			return nil
		}
		if err != nil {
			logf("%s: content review of %s: %v", cfg.Name, rel, err)
			if pol.Enforcing() && !pol.FailOpen {
				return pendingErr(err.Error())
			}
			return nil
		}
		if rec != nil {
			fresh.Fix = rec.Fix
		}
		rec = fresh
		st.mu.Lock()
		st.Content[hash] = rec
		// A first pass over a large mirror records thousands of these:
		// write the state now and then, not once per package.
		if time.Since(st.savedAt) > 20*time.Second {
			st.save()
		}
		st.mu.Unlock()
	}
	blocking := pol.Blocking(vuln.EcoDeb, rec.Name, rec.Findings)
	if len(blocking) == 0 {
		return nil
	}
	pf := &PkgFindings{Name: rec.Name, Version: rec.Version, Findings: rec.Findings, Fix: rec.Fix}
	g.queueFixes(cfg.Name)
	return g.refuse(cfg, pol, st, rel, pf, blocking)
}

// uninspectable means a package file could not be unpacked at all.
type uninspectable struct{ why string }

func (u *uninspectable) Error() string { return u.why }

func (g *Gate) reviewBlob(ctx context.Context, pol vuln.Policy, rel, hash string, size int64) (*contentRec, error) {
	// No verdict of any kind without working scanners, even for a
	// package that turns out to hold nothing they could match.
	if err := g.engine.Ready(ctx); err != nil {
		return nil, err
	}
	name, version := pkgOfRel(rel)
	rec := &contentRec{Rel: rel, Name: name, Version: version, PolicyKey: policyKey(pol), Stamp: g.engine.Stamp(ctx), CheckedAt: time.Now().UTC()}
	// What cannot be inspected is refused, not waved through.
	limit := pol.MaxContentBytes
	if limit > 0 && size > limit {
		return nil, &uninspectable{why: "is " + tooLarge}
	}
	unpackCap := int64(vuln.MaxUnpackBytes)
	if limit > 0 {
		unpackCap = 4 * limit // unpacked data is a few times the compressed size
	}
	doc := filepath.Join(g.dir, "sbom", hash+".cdx.json")
	none := filepath.Join(g.dir, "sbom", hash+".none")
	if _, err := os.Stat(none); err == nil {
		return rec, nil // catalogued before: nothing a scanner can match
	}
	if _, err := os.Stat(doc); err != nil {
		contentSlots <- struct{}{}
		n, skipped, err := g.catalogue(ctx, hash, doc, unpackCap)
		<-contentSlots
		if err != nil {
			return nil, err
		}
		if skipped != "" {
			return nil, &uninspectable{why: skipped}
		}
		if n == 0 {
			os.Remove(doc)
			_ = os.WriteFile(none, nil, 0o600)
			return rec, nil
		}
		rec.Components = n
	}
	findings, stamp, err := g.engine.ScanDocument(ctx, doc, lowestGated(pol))
	if err != nil {
		return nil, err
	}
	rec.Stamp = stamp
	rec.Findings, rec.Total = trim(pol, findings)
	return rec, nil
}

// catalogue unpacks the blob and writes its inventory to doc. skipped
// says why a package could not be inventoried at all.
func (g *Gate) catalogue(ctx context.Context, hash, doc string, limit int64) (n int, skipped string, err error) {
	work := filepath.Join(g.dir, "work")
	_ = os.MkdirAll(work, 0o755)
	tmp, err := os.MkdirTemp(work, "unpack-")
	if err != nil {
		return 0, "", err
	}
	defer os.RemoveAll(tmp)
	f, err := g.apt.OpenBlob(ctx, hash)
	if err != nil {
		return 0, "", err
	}
	_, err = apt.ExtractDeb(f, tmp, limit)
	f.Close()
	switch {
	case errors.Is(err, apt.ErrTooLarge):
		return 0, "unpacks to more than the content scan limit allows", nil
	case errors.Is(err, apt.ErrNotDeb):
		return 0, "is not a Debian package", nil
	case err != nil:
		return 0, "could not be unpacked (" + err.Error() + ")", nil
	}
	n, err = g.engine.Catalog(ctx, tmp, doc)
	if err != nil {
		return 0, "", err
	}
	return n, "", nil
}

// ReviewUpload vets a package uploaded to a hosted APT repository by
// its content. Hosted repositories are named "hosted-<repo>" in events
// and in the policy's exempt list.
func (g *Gate) ReviewUpload(ctx context.Context, repo, filename, hash string, size int64) error {
	cfg := remote.Config{Name: "hosted-" + repo}
	if !g.policy().Active(cfg.Name) {
		return nil
	}
	return g.ReviewContent(ctx, cfg, filename, hash, size)
}
