// Package pypi is a pull-through cache for Python package indexes (PEP 503
// simple API, PEP 691 JSON). A remote of type "pypi" points at an index
// such as https://pypi.org/simple or https://wheels.vllm.ai/gpt-oss; the
// proxy serves it at /pypi/<remote>/simple/ with file links rewritten to
// this server, fetching and caching each distribution file on first use.
package pypi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	htmlparse "golang.org/x/net/html"
	"ladon/internal/certs"
	"ladon/internal/remote"
	"ladon/internal/storage"
)

// Errors.
var (
	ErrNotFound = errors.New("not found")
	ErrUpstream = errors.New("upstream error")
)

// Link is one distribution file of a project.
type Link struct {
	Filename       string            `json:"filename"`
	URL            string            `json:"url"`
	Hashes         map[string]string `json:"hashes,omitempty"`
	RequiresPython string            `json:"requiresPython,omitempty"`
	Yanked         string            `json:"yanked,omitempty"` // "" or reason ("true" when no reason)
	Size           int64             `json:"size,omitempty"`
}

// ProjectIndex is the cached file list of a project.
type ProjectIndex struct {
	Name      string    `json:"name"`
	Links     []Link    `json:"links"`
	FetchedAt time.Time `json:"fetchedAt"`
	ETag      string    `json:"etag,omitempty"`
}

// FileMeta records a cached distribution file.
type FileMeta struct {
	Filename  string    `json:"filename"`
	Hash      string    `json:"hash"`
	Size      int64     `json:"size"`
	FetchedAt time.Time `json:"fetchedAt"`
}

// Proxy serves and caches package indexes.
type Proxy struct {
	store     *remote.Store
	cacheRoot string
	blobs     storage.Storage
	client    *http.Client
	mu        sync.Mutex
	inflight  map[string]*sync.Mutex
	gate      Gate
}

// NewProxy creates the proxy. cacheRoot is the remotes cache directory.
func NewProxy(store *remote.Store, cacheRoot string, blobs storage.Storage) *Proxy {
	return &Proxy{store: store, cacheRoot: cacheRoot, blobs: blobs, client: certs.Client(0), inflight: map[string]*sync.Mutex{}}
}

var normRe = regexp.MustCompile(`[-_.]+`)

// Normalize applies PEP 503 project name normalisation.
func Normalize(name string) string {
	return strings.ToLower(normRe.ReplaceAllString(strings.TrimSpace(name), "-"))
}

var projectRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
var fileRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)

func (p *Proxy) lock(key string) func() {
	p.mu.Lock()
	m, ok := p.inflight[key]
	if !ok {
		m = &sync.Mutex{}
		p.inflight[key] = m
	}
	p.mu.Unlock()
	m.Lock()
	return m.Unlock
}

func (p *Proxy) indexPath(cfg remote.Config, project string) string {
	return filepath.Join(p.cacheRoot, cfg.Name, "pypi", "simple", project+".json")
}

func (p *Proxy) fileMetaPath(cfg remote.Config, project, filename string) string {
	return filepath.Join(p.cacheRoot, cfg.Name, "pypi", "files", project, filename+".meta.json")
}

func (p *Proxy) readIndex(cfg remote.Config, project string) (*ProjectIndex, bool) {
	data, err := os.ReadFile(p.indexPath(cfg, project))
	if err != nil {
		return nil, false
	}
	var idx ProjectIndex
	if json.Unmarshal(data, &idx) != nil {
		return nil, false
	}
	return &idx, true
}

func writeJSON(path string, v interface{}) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (p *Proxy) newRequest(ctx context.Context, cfg remote.Config, rawURL string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ladon/1.0 (pypi cache)")
	if cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
	}
	return req, nil
}

// Project returns the (possibly cached) file list of a project. The
// upstream is consulted when the cache is older than the remote's TTL
// or force is set; a stale copy is served when the upstream is down.
func (p *Proxy) Project(ctx context.Context, cfg remote.Config, project string, force bool) (*ProjectIndex, error) {
	project = Normalize(project)
	if !projectRe.MatchString(project) {
		return nil, ErrNotFound
	}
	unlock := p.lock(cfg.Name + "/" + project)
	defer unlock()
	cached, have := p.readIndex(cfg, project)
	ttl := 10 * time.Minute
	if cfg.MetadataTTL > 0 {
		ttl = time.Duration(cfg.MetadataTTL) * time.Second
	}
	if have && !force && (cfg.Offline || time.Since(cached.FetchedAt) < ttl) {
		return cached, nil
	}
	if cfg.Offline {
		return nil, ErrNotFound
	}
	req, err := p.newRequest(ctx, cfg, strings.TrimRight(cfg.URL, "/")+"/"+project+"/")
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html;q=0.2, text/html;q=0.1")
	if have && cached.ETag != "" {
		req.Header.Set("If-None-Match", cached.ETag)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		if have {
			log.Printf("pypi remote %s: serving stale index for %s: %v", cfg.Name, project, err)
			return cached, nil
		}
		return nil, fmt.Errorf("%w: %v", ErrUpstream, err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotModified && have:
		cached.FetchedAt = time.Now().UTC()
		_ = writeJSON(p.indexPath(cfg, project), cached)
		return cached, nil
	case resp.StatusCode == http.StatusNotFound:
		if have {
			os.Remove(p.indexPath(cfg, project))
		}
		return nil, ErrNotFound
	case resp.StatusCode >= 400:
		if have {
			return cached, nil
		}
		return nil, fmt.Errorf("%w: %s returned %d for %s", ErrUpstream, cfg.URL, resp.StatusCode, project)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUpstream, err)
	}
	var links []Link
	ct := resp.Header.Get("Content-Type")
	if strings.Contains(ct, "json") {
		links, err = parseJSON(body)
	} else {
		links, err = parseHTML(body, resp.Request.URL)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: cannot parse index for %s: %v", ErrUpstream, project, err)
	}
	idx := &ProjectIndex{Name: project, Links: links, FetchedAt: time.Now().UTC(), ETag: resp.Header.Get("ETag")}
	if err := writeJSON(p.indexPath(cfg, project), idx); err != nil {
		return nil, err
	}
	return idx, nil
}

func parseJSON(body []byte) ([]Link, error) {
	var doc struct {
		Files []struct {
			Filename       string            `json:"filename"`
			URL            string            `json:"url"`
			Hashes         map[string]string `json:"hashes"`
			RequiresPython string            `json:"requires-python"`
			Yanked         interface{}       `json:"yanked"`
			Size           int64             `json:"size"`
		} `json:"files"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	out := make([]Link, 0, len(doc.Files))
	for _, f := range doc.Files {
		l := Link{Filename: f.Filename, URL: f.URL, Hashes: f.Hashes, RequiresPython: f.RequiresPython, Size: f.Size}
		switch y := f.Yanked.(type) {
		case bool:
			if y {
				l.Yanked = "true"
			}
		case string:
			l.Yanked = y
		}
		out = append(out, l)
	}
	return out, nil
}

func parseHTML(body []byte, base *url.URL) ([]Link, error) {
	doc, err := htmlparse.Parse(strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	var out []Link
	var walk func(n *htmlparse.Node)
	walk = func(n *htmlparse.Node) {
		if n.Type == htmlparse.ElementNode && n.Data == "a" {
			var href, reqPy, yanked string
			hasYanked := false
			for _, a := range n.Attr {
				switch a.Key {
				case "href":
					href = a.Val
				case "data-requires-python":
					reqPy = html.UnescapeString(a.Val)
				case "data-yanked":
					hasYanked = true
					yanked = a.Val
				}
			}
			text := ""
			if n.FirstChild != nil && n.FirstChild.Type == htmlparse.TextNode {
				text = strings.TrimSpace(n.FirstChild.Data)
			}
			if href != "" {
				u, err := base.Parse(href)
				if err == nil {
					l := Link{URL: u.String(), RequiresPython: reqPy}
					if frag := u.Fragment; frag != "" {
						if k, v, ok := strings.Cut(frag, "="); ok {
							l.Hashes = map[string]string{k: v}
						}
						u.Fragment = ""
						l.URL = u.String()
					}
					l.Filename = text
					if l.Filename == "" {
						l.Filename = filepath.Base(u.Path)
					}
					if hasYanked {
						if yanked == "" {
							yanked = "true"
						}
						l.Yanked = yanked
					}
					out = append(out, l)
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return out, nil
}

// ServeProject writes the project page with links rewritten to this server.
// base is the external prefix for file links, e.g. "/pypi/<remote>".
func (p *Proxy) ServeProject(ctx context.Context, w http.ResponseWriter, r *http.Request, cfg remote.Config, project, base string) error {
	idx, err := p.Project(ctx, cfg, project, false)
	if err != nil {
		return err
	}
	if p.gated(cfg) {
		// Refused versions are left out of the listing, so installers
		// resolve to the newest version that is allowed.
		blocked, err := p.gate.Review(ctx, cfg, idx.Name, Versions(idx))
		if err != nil {
			return err
		}
		if len(blocked) > 0 {
			filtered := *idx
			filtered.Links = make([]Link, 0, len(idx.Links))
			for _, l := range idx.Links {
				if _, bad := blocked[VersionOf(l.Filename)]; !bad {
					filtered.Links = append(filtered.Links, l)
				}
			}
			w.Header().Set("X-Ladon-Blocked-Versions", strconv.Itoa(len(blocked)))
			idx = &filtered
		}
	}
	wantJSON := strings.Contains(r.Header.Get("Accept"), "application/vnd.pypi.simple.v1+json")
	w.Header().Set("Cache-Control", "no-cache")
	if wantJSON {
		files := make([]map[string]interface{}, 0, len(idx.Links))
		for _, l := range idx.Links {
			f := map[string]interface{}{"filename": l.Filename, "url": base + "/files/" + idx.Name + "/" + l.Filename, "hashes": l.Hashes}
			if l.Hashes == nil {
				f["hashes"] = map[string]string{}
			}
			if l.RequiresPython != "" {
				f["requires-python"] = l.RequiresPython
			}
			if l.Yanked != "" {
				if l.Yanked == "true" {
					f["yanked"] = true
				} else {
					f["yanked"] = l.Yanked
				}
			}
			if l.Size > 0 {
				f["size"] = l.Size
			}
			files = append(files, f)
		}
		w.Header().Set("Content-Type", "application/vnd.pypi.simple.v1+json")
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		return enc.Encode(map[string]interface{}{"meta": map[string]interface{}{"api-version": "1.1"}, "name": idx.Name, "files": files})
	}
	var b strings.Builder
	b.WriteString("<!DOCTYPE html>\n<html>\n<head>\n<meta name=\"pypi:repository-version\" content=\"1.1\">\n<title>Links for " + html.EscapeString(idx.Name) + "</title>\n</head>\n<body>\n<h1>Links for " + html.EscapeString(idx.Name) + "</h1>\n")
	for _, l := range idx.Links {
		href := base + "/files/" + idx.Name + "/" + url.PathEscape(l.Filename)
		if h, ok := l.Hashes["sha256"]; ok {
			href += "#sha256=" + h
		} else {
			for k, v := range l.Hashes {
				href += "#" + k + "=" + v
				break
			}
		}
		b.WriteString("<a href=\"" + html.EscapeString(href) + "\"")
		if l.RequiresPython != "" {
			b.WriteString(" data-requires-python=\"" + html.EscapeString(l.RequiresPython) + "\"")
		}
		if l.Yanked != "" {
			if l.Yanked == "true" {
				b.WriteString(" data-yanked=\"\"")
			} else {
				b.WriteString(" data-yanked=\"" + html.EscapeString(l.Yanked) + "\"")
			}
		}
		b.WriteString(">" + html.EscapeString(l.Filename) + "</a><br/>\n")
	}
	b.WriteString("</body>\n</html>\n")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, err = io.WriteString(w, b.String())
	return err
}

// ServeRoot lists the projects cached so far (the simple API root is
// optional for pip; listing the whole upstream is not attempted).
func (p *Proxy) ServeRoot(w http.ResponseWriter, r *http.Request, cfg remote.Config, base string) {
	projects := p.CachedProjects(cfg.Name)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, "<!DOCTYPE html>\n<html>\n<head>\n<meta name=\"pypi:repository-version\" content=\"1.1\">\n<title>Simple index (%s)</title>\n</head>\n<body>\n", html.EscapeString(cfg.Name))
	for _, name := range projects {
		fmt.Fprintf(w, "<a href=\"%s/simple/%s/\">%s</a><br/>\n", html.EscapeString(base), name, name)
	}
	fmt.Fprint(w, "</body>\n</html>\n")
}

// CachedProjects lists projects with a cached index.
func (p *Proxy) CachedProjects(name string) []string {
	entries, _ := os.ReadDir(filepath.Join(p.cacheRoot, name, "pypi", "simple"))
	var out []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") {
			out = append(out, strings.TrimSuffix(e.Name(), ".json"))
		}
	}
	sort.Strings(out)
	return out
}

func (p *Proxy) readFileMeta(cfg remote.Config, project, filename string) (FileMeta, bool) {
	data, err := os.ReadFile(p.fileMetaPath(cfg, project, filename))
	if err != nil {
		return FileMeta{}, false
	}
	var m FileMeta
	if json.Unmarshal(data, &m) != nil || m.Hash == "" {
		return FileMeta{}, false
	}
	return m, true
}

// Fetch makes sure one distribution file is cached and returns its meta.
func (p *Proxy) Fetch(ctx context.Context, cfg remote.Config, project, filename string) (FileMeta, error) {
	project = Normalize(project)
	if !projectRe.MatchString(project) || !fileRe.MatchString(filename) {
		return FileMeta{}, ErrNotFound
	}
	if p.gated(cfg) {
		version := VersionOf(filename)
		blocked, err := p.gate.Review(ctx, cfg, project, []string{version})
		if err != nil {
			return FileMeta{}, err
		}
		if why, bad := blocked[version]; bad {
			// Never keep what policy refuses.
			os.Remove(p.fileMetaPath(cfg, project, filename))
			p.gate.Refused(cfg, project, filename, why)
			return FileMeta{}, &BlockedError{Reason: why}
		}
	}
	unlock := p.lock(cfg.Name + "/" + project + "/" + filename)
	defer unlock()
	if m, ok := p.readFileMeta(cfg, project, filename); ok {
		if ok, _ := p.blobs.Exists(ctx, m.Hash); ok {
			return m, nil
		}
	}
	if cfg.Offline {
		return FileMeta{}, ErrNotFound
	}
	idx, err := p.Project(ctx, cfg, project, false)
	if err != nil {
		return FileMeta{}, err
	}
	var link *Link
	for i := range idx.Links {
		if idx.Links[i].Filename == filename {
			link = &idx.Links[i]
			break
		}
	}
	if link == nil {
		// The index may be stale; refresh once.
		if idx, err = p.Project(ctx, cfg, project, true); err == nil {
			for i := range idx.Links {
				if idx.Links[i].Filename == filename {
					link = &idx.Links[i]
					break
				}
			}
		}
		if link == nil {
			return FileMeta{}, ErrNotFound
		}
	}
	req, err := p.newRequest(ctx, cfg, link.URL)
	if err != nil {
		return FileMeta{}, err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return FileMeta{}, fmt.Errorf("%w: %v", ErrUpstream, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return FileMeta{}, ErrNotFound
	}
	if resp.StatusCode >= 400 {
		return FileMeta{}, fmt.Errorf("%w: %s returned %d", ErrUpstream, link.URL, resp.StatusCode)
	}
	hash, n, err := p.blobs.StoreReader(ctx, resp.Body)
	if err != nil {
		return FileMeta{}, fmt.Errorf("%w: %v", ErrUpstream, err)
	}
	if want, ok := link.Hashes["sha256"]; ok && !strings.EqualFold(want, hash) {
		_ = p.blobs.Remove(ctx, hash)
		return FileMeta{}, fmt.Errorf("%w: sha256 mismatch for %s", ErrUpstream, filename)
	}
	m := FileMeta{Filename: filename, Hash: hash, Size: n, FetchedAt: time.Now().UTC()}
	if err := writeJSON(p.fileMetaPath(cfg, project, filename), m); err != nil {
		return FileMeta{}, err
	}
	return m, nil
}

// ServeFile streams a distribution file, fetching it on first use.
func (p *Proxy) ServeFile(ctx context.Context, w http.ResponseWriter, r *http.Request, cfg remote.Config, project, filename string) error {
	m, err := p.Fetch(ctx, cfg, project, filename)
	if err != nil {
		return err
	}
	f, err := p.blobs.Open(ctx, m.Hash)
	if err != nil {
		return err
	}
	defer f.Close()
	w.Header().Set("Content-Type", contentType(filename))
	w.Header().Set("ETag", `"`+m.Hash+`"`)
	w.Header().Set("X-Cache", "HIT")
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	http.ServeContent(w, r, filename, m.FetchedAt, f)
	return nil
}

func contentType(filename string) string {
	switch {
	case strings.HasSuffix(filename, ".whl"), strings.HasSuffix(filename, ".zip"):
		return "application/zip"
	case strings.HasSuffix(filename, ".tar.gz"), strings.HasSuffix(filename, ".tgz"):
		return "application/gzip"
	}
	return "application/octet-stream"
}

// VersionOf extracts the version from a wheel or sdist file name.
func VersionOf(filename string) string {
	name := filename
	switch {
	case strings.HasSuffix(name, ".whl"):
		parts := strings.Split(strings.TrimSuffix(name, ".whl"), "-")
		if len(parts) >= 2 {
			return parts[1]
		}
	default:
		for _, ext := range []string{".tar.gz", ".tgz", ".zip", ".tar.bz2", ".tar.xz"} {
			if strings.HasSuffix(name, ext) {
				name = strings.TrimSuffix(name, ext)
				if i := strings.LastIndex(name, "-"); i > 0 {
					return name[i+1:]
				}
			}
		}
	}
	return ""
}

// FetchVersion caches every file of one version (all platforms) and returns
// how many files and bytes were fetched or already present.
func (p *Proxy) FetchVersion(ctx context.Context, cfg remote.Config, project, version string, progress func(done, total int)) (int, int64, []string, error) {
	idx, err := p.Project(ctx, cfg, project, false)
	if err != nil {
		return 0, 0, nil, err
	}
	var wanted []Link
	for _, l := range idx.Links {
		if l.Yanked == "" && (version == "" || strings.EqualFold(VersionOf(l.Filename), version)) {
			wanted = append(wanted, l)
		}
	}
	if version == "" && len(wanted) > 0 {
		// Latest version only: pick the highest by a simple sort of the version strings of non-yanked files.
		latest := ""
		for _, l := range wanted {
			if v := VersionOf(l.Filename); compareVersions(v, latest) > 0 {
				latest = v
			}
		}
		var narrowed []Link
		for _, l := range wanted {
			if strings.EqualFold(VersionOf(l.Filename), latest) {
				narrowed = append(narrowed, l)
			}
		}
		wanted = narrowed
	}
	if len(wanted) == 0 {
		return 0, 0, nil, fmt.Errorf("%w: no files for %s %s", ErrNotFound, project, version)
	}
	var n int
	var bytes int64
	var errs []string
	for i, l := range wanted {
		if progress != nil {
			progress(i, len(wanted))
		}
		m, err := p.Fetch(ctx, cfg, idx.Name, l.Filename)
		if err != nil {
			errs = append(errs, l.Filename+": "+err.Error())
			continue
		}
		n++
		bytes += m.Size
	}
	if progress != nil {
		progress(len(wanted), len(wanted))
	}
	return n, bytes, errs, nil
}

// CachedFiles lists cached files of a project.
func (p *Proxy) CachedFiles(name, project string) []FileMeta {
	entries, _ := os.ReadDir(filepath.Join(p.cacheRoot, name, "pypi", "files", Normalize(project)))
	var out []FileMeta
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".meta.json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(p.cacheRoot, name, "pypi", "files", Normalize(project), e.Name()))
		if err != nil {
			continue
		}
		var m FileMeta
		if json.Unmarshal(data, &m) == nil && m.Hash != "" {
			out = append(out, m)
		}
	}
	return out
}

// Stats summarises a remote's cache.
func (p *Proxy) Stats(name string) (projects, files int, bytes int64) {
	projects = len(p.CachedProjects(name))
	filepath.Walk(filepath.Join(p.cacheRoot, name, "pypi", "files"), func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(path, ".meta.json") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		var m FileMeta
		if json.Unmarshal(data, &m) == nil && m.Hash != "" {
			files++
			bytes += m.Size
		}
		return nil
	})
	return
}

// Blobs returns every cached blob hash for a remote (for GC).
func (p *Proxy) Blobs(name string) []string {
	var out []string
	filepath.Walk(filepath.Join(p.cacheRoot, name, "pypi", "files"), func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(path, ".meta.json") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		var m FileMeta
		if json.Unmarshal(data, &m) == nil && m.Hash != "" {
			out = append(out, m.Hash)
		}
		return nil
	})
	return out
}

// Purge removes a remote's PyPI cache metadata.
func (p *Proxy) Purge(name string) error {
	return os.RemoveAll(filepath.Join(p.cacheRoot, name, "pypi"))
}

// Sync revalidates every cached project index and reports updated/unchanged.
func (p *Proxy) Sync(ctx context.Context, cfg remote.Config, onProject func(project, state string, err error)) {
	for _, project := range p.CachedProjects(cfg.Name) {
		before, _ := p.readIndex(cfg, project)
		idx, err := p.Project(ctx, cfg, project, true)
		state := "unchanged"
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				state = "removed"
				err = nil
			} else {
				state = "failed"
			}
		} else if before == nil || fingerprint(before.Links) != fingerprint(idx.Links) {
			state = "updated"
		}
		onProject(project, state, err)
	}
}

func fingerprint(links []Link) string {
	lines := make([]string, 0, len(links))
	for _, l := range links {
		lines = append(lines, l.Filename+"|"+l.URL+"|"+l.Hashes["sha256"])
	}
	sort.Strings(lines)
	h := sha256.New()
	for _, l := range lines {
		io.WriteString(h, l+"\n")
	}
	return hex.EncodeToString(h.Sum(nil))
}

// compareVersions is a pragmatic PEP 440-ish comparison: numeric segments
// compared numerically, pre-releases sort before finals.
func compareVersions(a, b string) int {
	if a == b {
		return 0
	}
	if b == "" {
		return 1
	}
	if a == "" {
		return -1
	}
	split := func(v string) ([]int, bool) {
		v = strings.ToLower(v)
		pre := strings.ContainsAny(v, "abr") && !strings.HasPrefix(v, "r")
		var nums []int
		cur := 0
		has := false
		for _, r := range v {
			if r >= '0' && r <= '9' {
				cur = cur*10 + int(r-'0')
				has = true
			} else {
				if has {
					nums = append(nums, cur)
				}
				cur, has = 0, false
			}
		}
		if has {
			nums = append(nums, cur)
		}
		return nums, pre
	}
	an, apre := split(a)
	bn, bpre := split(b)
	for i := 0; i < len(an) || i < len(bn); i++ {
		var x, y int
		if i < len(an) {
			x = an[i]
		}
		if i < len(bn) {
			y = bn[i]
		}
		if x != y {
			if x > y {
				return 1
			}
			return -1
		}
	}
	if apre != bpre {
		if apre {
			return -1
		}
		return 1
	}
	return 0
}
