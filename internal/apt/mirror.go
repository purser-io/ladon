package apt

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ulikunitz/xz"

	"ladon/internal/remote"
)

// ErrNoSpace is returned when a mirror sync would not fit on disk.
var ErrNoSpace = errors.New("not enough free space")

// MirrorResult summarises one mirror sync.
type MirrorResult struct {
	Suites     int      `json:"suites"`
	Indexes    int      `json:"indexes"`
	Packages   int      `json:"packages"`   // package files selected after retention
	Present    int      `json:"present"`    // already mirrored before this sync
	Downloaded int      `json:"downloaded"` // fetched in this sync
	Bytes      int64    `json:"bytes"`      // bytes fetched in this sync
	TotalBytes int64    `json:"totalBytes"` // size of the mirrored package set
	Excluded   int      `json:"excluded"`   // package files left out by retention
	Pruned     int      `json:"pruned"`     // package files dropped from the mirror
	Blocked    int      `json:"blocked"`    // package files refused by the vulnerability gate
	Failed     int      `json:"failed"`
	Errors     []string `json:"errors,omitempty"`
}

// MirrorProgress receives progress updates during a sync.
type MirrorProgress func(phase string, done, total int, bytes int64)

// SetSpaceCheck enables the free-space guard for mirror syncs; fn returns
// free bytes (or -1 when unknown). Only meaningful for local blob storage.
func (p *Proxy) SetSpaceCheck(fn func() int64) { p.freeSpace = fn }

type releaseEntry struct {
	Hash string
	Size int64
	Path string
	// SHA512 is set instead of Hash when the Release lists only SHA512.
	SHA512 string
}

// clearsignedBody extracts the signed text of an InRelease file.
func clearsignedBody(data []byte) []byte {
	s := string(data)
	start := strings.Index(s, "-----BEGIN PGP SIGNED MESSAGE-----")
	if start < 0 {
		return data
	}
	s = s[start:]
	// Armor headers end at the first blank line.
	if i := strings.Index(s, "\n\n"); i >= 0 {
		s = s[i+2:]
	}
	if i := strings.Index(s, "-----BEGIN PGP SIGNATURE-----"); i >= 0 {
		s = s[:i]
	}
	var out strings.Builder
	for _, line := range strings.Split(s, "\n") {
		out.WriteString(strings.TrimPrefix(line, "- "))
		out.WriteString("\n")
	}
	return []byte(out.String())
}

// parseRelease returns the file list of a Release file, keyed by path. It
// uses the SHA256 section, or SHA512 when that is all the file provides.
func parseRelease(data []byte) (map[string]releaseEntry, []string, error) {
	files, components, err := parseReleaseSection(data, "SHA256:")
	if err == nil && len(files) > 0 {
		return files, components, nil
	}
	files512, components, err512 := parseReleaseSection(data, "SHA512:")
	if err512 != nil || len(files512) == 0 {
		return nil, nil, errors.New("Release file has no SHA256 or SHA512 entries")
	}
	for k, e := range files512 {
		e.SHA512, e.Hash = e.Hash, ""
		files512[k] = e
	}
	return files512, components, nil
}

func parseReleaseSection(data []byte, header string) (map[string]releaseEntry, []string, error) {
	files := map[string]releaseEntry{}
	var components []string
	inSHA := false
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, " ") {
			inSHA = strings.HasPrefix(line, header)
			if strings.HasPrefix(line, "Components:") {
				components = strings.Fields(strings.TrimPrefix(line, "Components:"))
			}
			continue
		}
		if inSHA {
			f := strings.Fields(line)
			if len(f) != 3 {
				continue
			}
			size, err := strconv.ParseInt(f[1], 10, 64)
			if err != nil {
				continue
			}
			files[f[2]] = releaseEntry{Hash: strings.ToLower(f[0]), Size: size, Path: f[2]}
		}
	}
	return files, components, sc.Err()
}

// pkgEntry is one stanza of a Packages index.
type pkgEntry struct {
	Package, Version, Architecture, Filename, SHA256 string
	// Source and SourceVersion name the source package when it differs
	// from the binary ("Source: glibc (2.35-0ubuntu3)").
	Source, SourceVersion string
	Size                  int64
}

func parsePackages(r io.Reader, fn func(pkgEntry)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4<<20), 4<<20)
	var e pkgEntry
	flush := func() {
		if e.Filename != "" {
			fn(e)
		}
		e = pkgEntry{}
	}
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			continue
		}
		k, v, ok := strings.Cut(line, ": ")
		if !ok {
			continue
		}
		switch k {
		case "Package":
			e.Package = v
		case "Version":
			e.Version = v
		case "Architecture":
			e.Architecture = v
		case "Filename":
			e.Filename = v
		case "Source":
			e.Source, e.SourceVersion = v, ""
			if name, rest, ok := strings.Cut(v, " ("); ok {
				e.Source, e.SourceVersion = name, strings.TrimSuffix(rest, ")")
			}
		case "SHA256":
			e.SHA256 = strings.ToLower(v)
		case "Size":
			e.Size, _ = strconv.ParseInt(v, 10, 64)
		}
	}
	flush()
	return sc.Err()
}

var kernelABI = regexp.MustCompile(`(\d+\.\d+\.\d+-\d+)`)

func isKernelPackage(name string) bool {
	return strings.HasPrefix(name, "linux-") || strings.HasPrefix(name, "nvidia-") || strings.Contains(name, "restricted-modules")
}

func abiKey(abi string) []int {
	var out []int
	for _, p := range strings.FieldsFunc(abi, func(r rune) bool { return r == '.' || r == '-' }) {
		n, _ := strconv.Atoi(p)
		out = append(out, n)
	}
	return out
}

func lessInts(a, b []int) bool {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return len(a) < len(b)
}

// applyRetention returns the entries to mirror and how many were excluded.
func applyRetention(entries []pkgEntry, keepKernels, keepVersions int) ([]pkgEntry, int) {
	keep := entries
	if keepKernels > 0 {
		streams := map[string]map[string]bool{}
		for _, e := range keep {
			if !isKernelPackage(e.Package) {
				continue
			}
			if m := kernelABI.FindString(e.Package); m != "" {
				parts := strings.SplitN(m, ".", 3)
				stream := parts[0] + "." + parts[1]
				if streams[stream] == nil {
					streams[stream] = map[string]bool{}
				}
				streams[stream][m] = true
			}
		}
		allowed := map[string]bool{}
		for _, set := range streams {
			abis := make([]string, 0, len(set))
			for a := range set {
				abis = append(abis, a)
			}
			sort.Slice(abis, func(i, j int) bool { return lessInts(abiKey(abis[i]), abiKey(abis[j])) })
			if len(abis) > keepKernels {
				abis = abis[len(abis)-keepKernels:]
			}
			for _, a := range abis {
				allowed[a] = true
			}
		}
		var out []pkgEntry
		for _, e := range keep {
			if isKernelPackage(e.Package) {
				if m := kernelABI.FindString(e.Package); m != "" && !allowed[m] {
					continue
				}
			}
			out = append(out, e)
		}
		keep = out
	}
	if keepVersions > 0 {
		groups := map[string][]pkgEntry{}
		var order []string
		for _, e := range keep {
			k := e.Package + "\x00" + e.Architecture
			if _, ok := groups[k]; !ok {
				order = append(order, k)
			}
			groups[k] = append(groups[k], e)
		}
		var out []pkgEntry
		for _, k := range order {
			g := groups[k]
			sort.SliceStable(g, func(i, j int) bool { return CompareVersions(g[i].Version, g[j].Version) < 0 })
			// Distinct versions only; the same file can appear in several indexes.
			var versions []string
			for _, e := range g {
				if len(versions) == 0 || versions[len(versions)-1] != e.Version {
					versions = append(versions, e.Version)
				}
			}
			if len(versions) > keepVersions {
				versions = versions[len(versions)-keepVersions:]
			}
			ok := map[string]bool{}
			for _, v := range versions {
				ok[v] = true
			}
			for _, e := range g {
				if ok[e.Version] {
					out = append(out, e)
				}
			}
		}
		keep = out
	}
	return keep, len(entries) - len(keep)
}

// suiteBase returns the directory (relative to the remote root) holding the
// suite's Release file, and the directory package Filenames are relative to.
func suiteBase(m *remote.APTMirror, suite string) (releaseDir, poolBase string) {
	if m.Flat {
		if suite == "." {
			return "", ""
		}
		return suite + "/", suite
	}
	return "dists/" + suite + "/", ""
}

// fetchBlob downloads rel from the upstream into the blob store, verifying
// want (sha256) when given. A 404 returns ErrPkgNotFound.
func (p *Proxy) fetchBlob(ctx context.Context, cfg remote.Config, rel, want string) (string, int64, string, error) {
	if want != "" {
		if ok, _ := p.blobs.Exists(ctx, want); ok {
			return want, -1, "", nil
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.URL+"/"+rel, nil)
	if err != nil {
		return "", 0, "", err
	}
	req.Header.Set("User-Agent", "ladon/1.0 (apt mirror)")
	if cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return "", 0, "", fmt.Errorf("%w: %v", ErrUpstream, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusForbidden {
		return "", 0, "", ErrPkgNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return "", 0, "", fmt.Errorf("%w: %s returned %d", ErrUpstream, rel, resp.StatusCode)
	}
	hash, n, err := p.blobs.StoreReader(ctx, resp.Body)
	if err != nil {
		return "", 0, "", fmt.Errorf("%w: %v", ErrUpstream, err)
	}
	if want != "" && hash != want {
		_ = p.blobs.Remove(ctx, hash)
		return "", 0, "", fmt.Errorf("%w: sha256 mismatch for %s", ErrUpstream, rel)
	}
	return hash, n, resp.Header.Get("Content-Type"), nil
}

// retryDelays are the waits between attempts for transient download
// failures (dropped connections, 5xx, truncated or corrupted bodies).
var retryDelays = []time.Duration{2 * time.Second, 10 * time.Second, 30 * time.Second}

// fetchWithRetry downloads one package file, retrying transient failures.
// A missing file (404) or a cancelled context is not retried.
func (p *Proxy) fetchWithRetry(ctx context.Context, cfg remote.Config, rel, want string) (string, int64, error) {
	var lastErr error
	for attempt := 0; attempt <= len(retryDelays); attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return "", 0, ctx.Err()
			case <-time.After(retryDelays[attempt-1]):
			}
		}
		hash, n, _, err := p.fetchBlob(ctx, cfg, rel, want)
		if err == nil {
			return hash, n, nil
		}
		lastErr = err
		if errors.Is(err, ErrPkgNotFound) || ctx.Err() != nil {
			break
		}
	}
	return "", 0, lastErr
}

func (p *Proxy) verifySHA512(ctx context.Context, hash, want string) error {
	f, err := p.blobs.Open(ctx, hash)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha512.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != strings.ToLower(want) {
		return fmt.Errorf("%w: sha512 mismatch", ErrUpstream)
	}
	return nil
}

func (p *Proxy) readBlob(ctx context.Context, hash string) ([]byte, error) {
	f, err := p.blobs.Open(ctx, hash)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

func decompressIndex(name string, data []byte) (io.Reader, error) {
	switch {
	case strings.HasSuffix(name, ".gz"):
		return gzip.NewReader(bytes.NewReader(data))
	case strings.HasSuffix(name, ".xz"):
		return xz.NewReader(bytes.NewReader(data))
	default:
		return bytes.NewReader(data), nil
	}
}

// selectIndexes picks the index files to mirror from a Release listing.
func selectIndexes(m *remote.APTMirror, listed map[string]releaseEntry, relComponents []string) []releaseEntry {
	var out []releaseEntry
	if m.Flat {
		for name, e := range listed {
			base := strings.TrimSuffix(strings.TrimSuffix(path.Base(name), ".gz"), ".xz")
			if base == "Packages" {
				out = append(out, e)
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
		return out
	}
	comps := m.Components
	if len(comps) == 0 {
		comps = relComponents
	}
	archs := append([]string{}, m.Architectures...)
	archs = append(archs, "all")
	var prefixes []string
	for _, c := range comps {
		for _, a := range archs {
			prefixes = append(prefixes, c+"/binary-"+a+"/")
			prefixes = append(prefixes, c+"/cnf/Commands-"+a)
			prefixes = append(prefixes, c+"/dep11/Components-"+a+".yml")
		}
		prefixes = append(prefixes, c+"/i18n/Translation-en")
		prefixes = append(prefixes, c+"/i18n/Index")
	}
	for name, e := range listed {
		for _, pre := range prefixes {
			if strings.HasPrefix(name, pre) {
				out = append(out, e)
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

type suiteSnapshot struct {
	releaseDir string
	signed     map[string]CacheMeta // InRelease, Release, Release.gpg
	indexes    map[string]CacheMeta // rel path -> meta
}

// Mirror downloads the configured suites completely and then switches the
// served indexes to the new snapshot. Package files no longer selected are
// pruned from the mirror (garbage collection reclaims their blobs).
func (p *Proxy) Mirror(ctx context.Context, cfg remote.Config, progress MirrorProgress) (*MirrorResult, error) {
	m := cfg.Mirror
	if m == nil {
		return nil, errors.New("remote is not configured as a mirror")
	}
	if progress == nil {
		progress = func(string, int, int, int64) {}
	}
	res := &MirrorResult{}
	var snapshots []suiteSnapshot
	wanted := map[string]pkgEntry{} // rel path -> entry
	// reviewContent marks packages of suites without advisories: the gate
	// inspects their content once they are downloaded.
	reviewContent := map[string]bool{}
	for si, suite := range m.Suites {
		releaseDir, poolBase := suiteBase(m, suite)
		progress(fmt.Sprintf("reading %s (%d/%d)", suiteLabel(suite), si+1, len(m.Suites)), 0, 0, 0)
		snap := suiteSnapshot{releaseDir: releaseDir, signed: map[string]CacheMeta{}, indexes: map[string]CacheMeta{}}
		var releaseData []byte
		for _, name := range []string{"InRelease", "Release", "Release.gpg"} {
			hash, n, ct, err := p.fetchBlob(ctx, cfg, releaseDir+name, "")
			if errors.Is(err, ErrPkgNotFound) {
				continue
			}
			if err != nil {
				return res, fmt.Errorf("%s: %w", releaseDir+name, err)
			}
			snap.signed[releaseDir+name] = CacheMeta{Hash: hash, Size: n, ContentType: ct, FetchedAt: time.Now().UTC()}
			if name == "Release" {
				releaseData, _ = p.readBlob(ctx, hash)
			}
		}
		if releaseData == nil {
			// Some repositories publish only the clear-signed InRelease.
			if m, ok := snap.signed[releaseDir+"InRelease"]; ok {
				if data, err := p.readBlob(ctx, m.Hash); err == nil {
					releaseData = clearsignedBody(data)
				}
			}
		}
		if releaseData == nil {
			return res, fmt.Errorf("%s: no Release or InRelease file", suiteLabel(suite))
		}
		listed, relComponents, err := parseRelease(releaseData)
		if err != nil {
			return res, fmt.Errorf("%s: %w", suiteLabel(suite), err)
		}
		var entries []pkgEntry
		parsed := map[string]bool{} // Packages family already parsed (by directory)
		for _, idx := range selectIndexes(m, listed, relComponents) {
			if ctx.Err() != nil {
				return res, ctx.Err()
			}
			rel := releaseDir + idx.Path
			hash, n, ct, err := p.fetchBlob(ctx, cfg, rel, idx.Hash)
			if errors.Is(err, ErrPkgNotFound) {
				continue // listed but not published (e.g. uncompressed Packages)
			}
			if err != nil {
				return res, fmt.Errorf("%s: %w", rel, err)
			}
			if idx.SHA512 != "" {
				if err := p.verifySHA512(ctx, hash, idx.SHA512); err != nil {
					_ = p.blobs.Remove(ctx, hash)
					return res, fmt.Errorf("%s: %w", rel, err)
				}
			}
			if n < 0 {
				n = idx.Size
			}
			snap.indexes[rel] = CacheMeta{Hash: hash, Size: n, ContentType: ct, FetchedAt: time.Now().UTC()}
			res.Indexes++
			base := path.Base(idx.Path)
			if strings.HasPrefix(base, "Packages") && !parsed[path.Dir(idx.Path)] {
				data, err := p.readBlob(ctx, hash)
				if err != nil {
					return res, err
				}
				r, err := decompressIndex(base, data)
				if err != nil {
					return res, fmt.Errorf("%s: %w", rel, err)
				}
				if err := parsePackages(r, func(e pkgEntry) { entries = append(entries, e) }); err != nil {
					return res, fmt.Errorf("%s: %w", rel, err)
				}
				parsed[path.Dir(idx.Path)] = true
			}
		}
		// The vulnerability gate goes first, so that retention then keeps
		// the newest versions that are allowed (the fixed ones) rather
		// than the newest that exist.
		suiteContent := false
		if p.gated(cfg) {
			progress(fmt.Sprintf("checking %s for vulnerabilities", suiteLabel(suite)), 0, 0, 0)
			var pkgs []IndexedPackage
			for _, e := range entries {
				if ip, ok := indexed(e, poolBase); ok {
					pkgs = append(pkgs, ip)
				}
			}
			blocked, content, err := p.gate.ReviewSuite(ctx, cfg, SuiteInfo{Key: releaseDir, Fields: ReleaseFields(releaseData)}, pkgs)
			if err != nil {
				return res, fmt.Errorf("vulnerability review of %s: %w", suiteLabel(suite), err)
			}
			suiteContent = content
			if len(blocked) > 0 {
				allowed := entries[:0]
				for _, e := range entries {
					if ip, ok := indexed(e, poolBase); ok {
						if _, bad := blocked[ip.Rel]; bad {
							res.Blocked++
							continue
						}
					}
					allowed = append(allowed, e)
				}
				entries = allowed
			}
		}
		kept, excluded := applyRetention(entries, m.KeepKernels, m.KeepVersions)
		res.Excluded += excluded
		for _, e := range kept {
			rel := strings.TrimPrefix(path.Clean(path.Join(poolBase, e.Filename)), "/")
			if strings.Contains(rel, "..") || e.SHA256 == "" {
				continue
			}
			wanted[rel] = e
			if suiteContent {
				reviewContent[rel] = true
			}
		}
		snapshots = append(snapshots, snap)
		res.Suites++
	}

	// Work out what is missing and check the space.
	type job struct {
		rel string
		e   pkgEntry
		// held: the content is already stored and only needs its review.
		held bool
	}
	var missing []job
	var need int64
	for rel, e := range wanted {
		res.TotalBytes += e.Size
		if mm, ok := p.readMeta(cfg, rel); ok && mm.Hash == e.SHA256 {
			if ok, _ := p.blobs.Exists(ctx, e.SHA256); ok {
				res.Present++
				if reviewContent[rel] {
					missing = append(missing, job{rel, e, true})
				}
				continue
			}
		}
		if ok, _ := p.blobs.Exists(ctx, e.SHA256); ok {
			// Content already stored (e.g. shared between suites): just record it.
			res.Present++
			if reviewContent[rel] {
				missing = append(missing, job{rel, e, true})
				continue
			}
			p.writeMetaFor(cfg, rel, CacheMeta{Hash: e.SHA256, Size: e.Size, FetchedAt: time.Now().UTC(), ContentType: contentTypeFor(rel)})
			continue
		}
		missing = append(missing, job{rel, e, false})
		need += e.Size
	}
	res.Packages = len(wanted)
	if p.freeSpace != nil {
		if free := p.freeSpace(); free >= 0 && need > free-(2<<30) {
			return res, fmt.Errorf("%w: %.1f GB to download, %.1f GB free (keep 2 GB spare); narrow the suites or components, or set keepKernels/keepVersions", ErrNoSpace, float64(need)/1e9, float64(free)/1e9)
		}
	}
	sort.Slice(missing, func(i, j int) bool { return missing[i].rel < missing[j].rel })

	// Download in parallel.
	workers := m.Concurrency
	if workers <= 0 {
		workers = 6
	}
	var done, failed, blockedContent int64
	var bytesDone int64
	refused := map[string]bool{}
	var refusedMu sync.Mutex
	var errMu sync.Mutex
	jobs := make(chan job)
	var wg sync.WaitGroup
	total := len(missing)
	progress("downloading packages", 0, total, 0)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				var hash string
				var n int64
				var err error
				if j.held {
					hash = j.e.SHA256
				} else {
					hash, n, err = p.fetchWithRetry(ctx, cfg, j.rel, j.e.SHA256)
				}
				if err == nil && reviewContent[j.rel] {
					if rerr := p.gate.ReviewContent(ctx, cfg, j.rel, hash, j.e.Size); rerr != nil {
						var be *BlockedError
						if errors.As(rerr, &be) && !be.Pending {
							// Refused: it stays out of the mirror.
							os.Remove(p.metaPath(cfg, j.rel))
							atomic.AddInt64(&blockedContent, 1)
							refusedMu.Lock()
							refused[j.rel] = true
							refusedMu.Unlock()
							d := atomic.AddInt64(&done, 1)
							progress("downloading packages", int(d), total, atomic.LoadInt64(&bytesDone))
							continue
						}
						err = rerr
					}
				}
				if err != nil {
					atomic.AddInt64(&failed, 1)
					errMu.Lock()
					if len(res.Errors) < 20 {
						res.Errors = append(res.Errors, j.rel+": "+err.Error())
					}
					errMu.Unlock()
				} else {
					if n < 0 {
						n = 0
					}
					p.writeMetaFor(cfg, j.rel, CacheMeta{Hash: hash, Size: j.e.Size, FetchedAt: time.Now().UTC(), ContentType: contentTypeFor(j.rel)})
					atomic.AddInt64(&bytesDone, n)
				}
				d := atomic.AddInt64(&done, 1)
				progress("downloading packages", int(d), total, atomic.LoadInt64(&bytesDone))
			}
		}()
	}
	for _, j := range missing {
		if ctx.Err() != nil {
			break
		}
		jobs <- j
	}
	close(jobs)
	wg.Wait()
	res.Downloaded = int(done - failed - blockedContent)
	res.Blocked += int(blockedContent)
	for rel, e := range wanted {
		if refused[rel] {
			res.TotalBytes -= e.Size
			delete(wanted, rel)
		}
	}
	res.Packages = len(wanted)
	res.Failed = int(failed)
	res.Bytes = bytesDone
	if ctx.Err() != nil {
		return res, ctx.Err()
	}
	if failed > 0 {
		// Keep serving the previous snapshot: its packages are all present.
		return res, fmt.Errorf("%d package files failed; indexes not switched", failed)
	}

	// Commit: indexes first, then the signed Release files that point to them.
	progress("switching indexes", total, total, bytesDone)
	for _, s := range snapshots {
		for rel, meta := range s.indexes {
			p.writeMetaFor(cfg, rel, meta)
		}
	}
	for _, s := range snapshots {
		for rel, meta := range s.signed {
			p.writeMetaFor(cfg, rel, meta)
		}
	}
	// Prune package files that are no longer selected.
	all, _ := p.listCache(cfg.Name)
	for _, f := range all {
		if !isPackageFile(f.Path) {
			continue
		}
		if _, ok := wanted[f.Path]; ok {
			continue
		}
		if os.Remove(p.metaPath(cfg, f.Path)) == nil {
			res.Pruned++
		}
	}
	return res, nil
}

func suiteLabel(s string) string {
	if s == "." {
		return "repository root"
	}
	return s
}

func isPackageFile(rel string) bool {
	return strings.HasSuffix(rel, ".deb") || strings.HasSuffix(rel, ".udeb") || strings.HasSuffix(rel, ".ddeb")
}

func contentTypeFor(rel string) string {
	if isPackageFile(rel) {
		return "application/vnd.debian.binary-package"
	}
	return ""
}

func (p *Proxy) readMeta(cfg remote.Config, rel string) (CacheMeta, bool) {
	var m CacheMeta
	data, err := os.ReadFile(p.metaPath(cfg, rel))
	if err != nil {
		return m, false
	}
	if err := jsonUnmarshal(data, &m); err != nil || m.Hash == "" {
		return m, false
	}
	return m, true
}

func (p *Proxy) writeMetaFor(cfg remote.Config, rel string, m CacheMeta) {
	mp := p.metaPath(cfg, rel)
	if err := os.MkdirAll(filepath.Dir(mp), 0o755); err != nil {
		return
	}
	tmp := mp + ".tmp"
	data, _ := jsonMarshal(m)
	if os.WriteFile(tmp, data, 0o644) == nil {
		_ = os.Rename(tmp, mp)
	}
}

// byHash extracts the digest from a .../by-hash/SHA256/<digest> path.
func byHash(rel string) (string, bool) {
	i := strings.Index(rel, "/by-hash/SHA256/")
	if i < 0 {
		return "", false
	}
	h := strings.ToLower(rel[i+len("/by-hash/SHA256/"):])
	if len(h) != 64 {
		return "", false
	}
	if _, err := hex.DecodeString(h); err != nil {
		return "", false
	}
	return h, true
}

// sha256Hex is used by tests.
func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
