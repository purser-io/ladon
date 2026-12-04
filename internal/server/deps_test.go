package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func waitDepJob(t *testing.T, e *env, token, id string) map[string]interface{} {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		resp, data := e.do(http.MethodGet, "/api/jobs/"+id+"?wait=true", token, nil)
		if resp.StatusCode != 200 {
			t.Fatalf("job %s: %d %s", id, resp.StatusCode, data)
		}
		var job map[string]interface{}
		decode(t, data, &job)
		if job["status"] != "running" {
			return job
		}
	}
	t.Fatalf("job %s did not finish", id)
	return nil
}

// fakePyPI serves a PEP 503 index for one project with two versions.
func fakePyPI(t *testing.T) (*httptest.Server, map[string][]byte, *int64) {
	t.Helper()
	files := map[string][]byte{
		"demo_pkg-1.0.0-py3-none-any.whl": []byte("wheel-1.0.0"),
		"demo_pkg-1.0.0.tar.gz":           []byte("sdist-1.0.0"),
		"demo_pkg-1.1.0-py3-none-any.whl": []byte("wheel-1.1.0"),
	}
	var hits int64
	mux := http.NewServeMux()
	mux.HandleFunc("/simple/demo-pkg/", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><body><h1>Links for demo-pkg</h1>\n")
		for name, data := range files {
			sum := sha256.Sum256(data)
			fmt.Fprintf(w, `<a href="../../packages/%s#sha256=%s" data-requires-python="&gt;=3.8">%s</a><br/>`+"\n", name, hex.EncodeToString(sum[:]), name)
		}
		fmt.Fprint(w, "</body></html>")
	})
	mux.HandleFunc("/packages/", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		name := strings.TrimPrefix(r.URL.Path, "/packages/")
		data, ok := files[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(data)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, files, &hits
}

func TestPyPIProxy(t *testing.T) {
	e := newEnv(t)
	admin := e.login("admin", "admin123")
	up, files, hits := fakePyPI(t)

	resp, data := e.do(http.MethodPost, "/api/remotes", admin, map[string]interface{}{"name": "pypi", "type": "pypi", "url": up.URL + "/simple", "metadataTTL": 3600})
	if resp.StatusCode != 201 || !strings.Contains(string(data), `"type":"pypi"`) {
		t.Fatalf("create pypi remote: %d %s", resp.StatusCode, data)
	}
	// Project page: links rewritten to this server, hash and requires-python kept.
	resp, data = e.do(http.MethodGet, "/pypi/pypi/simple/Demo_Pkg/", "", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("normalised redirect should land on the project page: %d", resp.StatusCode)
	}
	page := string(data)
	if !strings.Contains(page, `href="/pypi/pypi/files/demo-pkg/demo_pkg-1.1.0-py3-none-any.whl#sha256=`) || !strings.Contains(page, `data-requires-python="&gt;=3.8"`) || strings.Contains(page, up.URL) {
		t.Fatalf("project page: %s", page)
	}
	// JSON API.
	resp, data = e.do(http.MethodGet, "/pypi/pypi/simple/demo-pkg/", "", nil, "Accept", "application/vnd.pypi.simple.v1+json")
	if resp.Header.Get("Content-Type") != "application/vnd.pypi.simple.v1+json" || !strings.Contains(string(data), `"name":"demo-pkg"`) || !strings.Contains(string(data), `"requires-python":">=3.8"`) {
		t.Fatalf("json page: %s %s", resp.Header.Get("Content-Type"), data)
	}
	// Files are fetched on first use, verified, then served from cache.
	before := atomic.LoadInt64(hits)
	resp, data = e.do(http.MethodGet, "/pypi/pypi/files/demo-pkg/demo_pkg-1.1.0-py3-none-any.whl", "", nil)
	if resp.StatusCode != 200 || string(data) != "wheel-1.1.0" || resp.Header.Get("Content-Type") != "application/zip" {
		t.Fatalf("file: %d %q %s", resp.StatusCode, data, resp.Header.Get("Content-Type"))
	}
	e.do(http.MethodGet, "/pypi/pypi/files/demo-pkg/demo_pkg-1.1.0-py3-none-any.whl", "", nil)
	if atomic.LoadInt64(hits)-before != 1 {
		t.Fatalf("second download should be served from cache, got %d upstream hits", atomic.LoadInt64(hits)-before)
	}
	if resp, _ := e.do(http.MethodGet, "/pypi/pypi/files/demo-pkg/nope.whl", "", nil); resp.StatusCode != 404 {
		t.Fatalf("unknown file should be 404, got %d", resp.StatusCode)
	}
	// Corrupted upstream content is refused.
	files["demo_pkg-1.0.0.tar.gz"] = []byte("tampered")
	if resp, data := e.do(http.MethodGet, "/pypi/pypi/files/demo-pkg/demo_pkg-1.0.0.tar.gz", "", nil); resp.StatusCode != 502 || !strings.Contains(string(data), "sha256 mismatch") {
		t.Fatalf("tampered file should be 502: %d %s", resp.StatusCode, data)
	}
	files["demo_pkg-1.0.0.tar.gz"] = []byte("sdist-1.0.0") // restore so the index is unchanged again
	// Remote view carries cache stats; sync revalidates the index.
	resp, data = e.do(http.MethodGet, "/api/remotes/pypi", admin, nil)
	if !strings.Contains(string(data), `"repositories":1`) || !strings.Contains(string(data), `"files":1`) {
		t.Fatalf("remote stats: %s", data)
	}
	e.do(http.MethodPost, "/api/remotes/pypi/sync", admin, nil)
	rep := waitSync(t, e, admin, "pypi")
	if rep["checked"].(float64) != 1 || rep["unchanged"].(float64) != 1 {
		t.Fatalf("pypi sync: %v", rep)
	}
	// Root lists cached projects.
	resp, data = e.do(http.MethodGet, "/pypi/pypi/simple/", "", nil)
	if resp.StatusCode != 200 || !strings.Contains(string(data), `href="/pypi/pypi/simple/demo-pkg/"`) {
		t.Fatalf("root: %d %s", resp.StatusCode, data)
	}
	// Unknown remote / wrong type.
	if resp, _ := e.do(http.MethodGet, "/pypi/nope/simple/demo-pkg/", "", nil); resp.StatusCode != 404 {
		t.Fatalf("unknown pypi remote should be 404, got %d", resp.StatusCode)
	}
}

func TestFileMirrorAndDependencies(t *testing.T) {
	e := newEnv(t)
	admin := e.login("admin", "admin123")
	e.do(http.MethodPost, "/api/users", admin, map[string]interface{}{"username": "dev", "email": "d@x", "password": "devpass123", "role": "user"})
	dev := e.login("dev", "devpass123")

	// Upstreams: a file server, a Hub with a kernels repo, a PyPI index.
	var fileHits int64
	fileSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&fileHits, 1)
		if r.URL.Path != "/encodings/o200k_base.tiktoken" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("ETag", `"enc-v1"`)
		if r.Header.Get("If-None-Match") == `"enc-v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Write([]byte("IQ== 0\nIg== 1\n"))
	}))
	defer fileSrv.Close()
	hub, hubGets := fakeHub(t, strings.Repeat("ee", 20), map[string]string{"build.toml": "[general]\nname = \"kernels\"\n", "kernel.so": strings.Repeat("k", 3000)})
	pyp, _, _ := fakePyPI(t)
	e.do(http.MethodPost, "/api/remotes", admin, map[string]interface{}{"name": "hub", "url": hub.URL, "metadataTTL": 3600})
	e.do(http.MethodPost, "/api/remotes", admin, map[string]interface{}{"name": "pypi", "type": "pypi", "url": pyp.URL + "/simple", "metadataTTL": 3600})

	// A gpt-oss style model: config.json with model_type gpt_oss.
	resp, _ := e.do(http.MethodPost, "/api/repos/create", dev, map[string]string{"name": "gpt-oss-20b", "organization": "dev", "type": "model"})
	if resp.StatusCode != 200 {
		t.Fatalf("create: %d", resp.StatusCode)
	}
	e.do(http.MethodPost, "/api/upload/model/dev/gpt-oss-20b/config.json", dev, []byte(`{"model_type": "gpt_oss", "num_hidden_layers": 24}`))

	// Suggestions come from config.json; the list starts empty.
	resp, data := e.do(http.MethodGet, "/api/repositories/dev/gpt-oss-20b/dependencies", dev, nil)
	if resp.StatusCode != 200 || !strings.Contains(string(data), `"dependencies":[]`) || !strings.Contains(string(data), `"id":"gpt-oss"`) {
		t.Fatalf("dependencies (empty): %d %s", resp.StatusCode, data)
	}
	if resp, _ := e.do(http.MethodGet, "/api/repositories/dev/gpt-oss-20b/dependencies", "", nil); resp.StatusCode != 401 {
		t.Fatalf("anonymous dependencies should be 401, got %d", resp.StatusCode)
	}
	// Writers may add hub and pip dependencies but not URL ones.
	deps := []map[string]interface{}{
		{"kind": "hub", "repo": "up/tiny", "note": "kernels"},
		{"kind": "pip", "package": "Demo_Pkg", "version": "1.1.0"},
	}
	resp, data = e.do(http.MethodPut, "/api/repositories/dev/gpt-oss-20b/dependencies", dev, map[string]interface{}{"dependencies": append(deps, map[string]interface{}{"kind": "url", "url": fileSrv.URL + "/encodings/o200k_base.tiktoken", "collection": "tiktoken"})})
	if resp.StatusCode != 403 {
		t.Fatalf("writer adding a url dependency should be 403, got %d %s", resp.StatusCode, data)
	}
	resp, data = e.do(http.MethodPut, "/api/repositories/dev/gpt-oss-20b/dependencies", dev, map[string]interface{}{"dependencies": deps})
	if resp.StatusCode != 200 || !strings.Contains(string(data), `"package":"demo-pkg"`) || !strings.Contains(string(data), `"repoType":"model"`) || !strings.Contains(string(data), `"state":"missing"`) {
		t.Fatalf("put dependencies: %d %s", resp.StatusCode, data)
	}
	resp, data = e.do(http.MethodPut, "/api/repositories/dev/gpt-oss-20b/dependencies", dev, map[string]interface{}{"dependencies": []map[string]interface{}{{"kind": "hub", "repo": "notaslashname"}}})
	if resp.StatusCode != 400 {
		t.Fatalf("bad hub repo should be 400: %d %s", resp.StatusCode, data)
	}
	// Admin adds the tiktoken file.
	resp, data = e.do(http.MethodPut, "/api/repositories/dev/gpt-oss-20b/dependencies", admin, map[string]interface{}{"dependencies": append(deps, map[string]interface{}{"kind": "url", "url": fileSrv.URL + "/encodings/o200k_base.tiktoken", "collection": "tiktoken", "note": "harmony"})})
	if resp.StatusCode != 200 || !strings.Contains(string(data), `"path":"o200k_base.tiktoken"`) || !strings.Contains(string(data), `"servedAt":"/files/tiktoken/o200k_base.tiktoken"`) {
		t.Fatalf("admin put: %d %s", resp.StatusCode, data)
	}
	// Fetch everything.
	resp, data = e.do(http.MethodPost, "/api/repositories/dev/gpt-oss-20b/dependencies/fetch", dev, nil)
	if resp.StatusCode != 202 {
		t.Fatalf("fetch: %d %s", resp.StatusCode, data)
	}
	var job map[string]interface{}
	decode(t, data, &job)
	job = waitDepJob(t, e, dev, job["id"].(string))
	if job["status"] != "done" {
		t.Fatalf("fetch job: %v", job)
	}
	resp, data = e.do(http.MethodGet, "/api/repositories/dev/gpt-oss-20b/dependencies", dev, nil)
	s := string(data)
	if strings.Count(s, `"state":"cached"`) != 3 || !strings.Contains(s, `"cached":2`) {
		t.Fatalf("after fetch: %s", s)
	}
	if atomic.LoadInt64(hubGets) != 2 || atomic.LoadInt64(&fileHits) != 1 {
		t.Fatalf("expected 2 hub downloads and 1 file fetch, got %d and %d", atomic.LoadInt64(hubGets), atomic.LoadInt64(&fileHits))
	}
	// The pieces are now served by this server.
	resp, data = e.do(http.MethodGet, "/files/tiktoken/o200k_base.tiktoken", "", nil)
	if resp.StatusCode != 200 || string(data) != "IQ== 0\nIg== 1\n" || resp.Header.Get("Content-Type") != "text/plain" {
		t.Fatalf("mirrored file: %d %q", resp.StatusCode, data)
	}
	resp, _ = e.do(http.MethodGet, "/remotes/hub/up/tiny/resolve/main/kernel.so", "", nil)
	if resp.StatusCode != 200 || resp.Header.Get("X-Cache") != "HIT" {
		t.Fatalf("kernel should be cached: %d %s", resp.StatusCode, resp.Header.Get("X-Cache"))
	}
	resp, data = e.do(http.MethodGet, "/pypi/pypi/files/demo-pkg/demo_pkg-1.1.0-py3-none-any.whl", "", nil)
	if resp.StatusCode != 200 || string(data) != "wheel-1.1.0" {
		t.Fatalf("pip wheel: %d %q", resp.StatusCode, data)
	}
	// Second fetch: the file is revalidated (304), nothing re-downloaded.
	e.do(http.MethodPost, "/api/repositories/dev/gpt-oss-20b/dependencies/fetch", dev, nil)
	resp, data = e.do(http.MethodGet, "/api/jobs?kind=dependencies", dev, nil)
	decode(t, data, &job)
	items := job["items"].([]interface{})
	job = waitDepJob(t, e, dev, items[0].(map[string]interface{})["id"].(string))
	if job["status"] != "done" || atomic.LoadInt64(hubGets) != 2 || atomic.LoadInt64(&fileHits) != 2 {
		t.Fatalf("refetch: %v hub=%d file=%d", job["status"], atomic.LoadInt64(hubGets), atomic.LoadInt64(&fileHits))
	}
	// Presets append to the list; admin file management works.
	resp, data = e.do(http.MethodPut, "/api/repositories/dev/gpt-oss-20b/dependencies", admin, map[string]interface{}{"preset": "gpt-oss"})
	if resp.StatusCode != 200 || !strings.Contains(string(data), "kernels-community/gpt-oss-triton-kernels") || !strings.Contains(string(data), "openai-harmony") {
		t.Fatalf("preset: %d %s", resp.StatusCode, data)
	}
	resp, data = e.do(http.MethodGet, "/api/files", admin, nil)
	if resp.StatusCode != 200 || !strings.Contains(string(data), `"cacheKey":"`) || !strings.Contains(string(data), `"tiktoken":[`) {
		t.Fatalf("files list: %d %s", resp.StatusCode, data)
	}
	if resp, _ := e.do(http.MethodGet, "/api/files", dev, nil); resp.StatusCode != 403 {
		t.Fatalf("files list should be admin only, got %d", resp.StatusCode)
	}
	// Garbage collection keeps the mirrored file and the wheel.
	resp, data = e.do(http.MethodPost, "/api/storage/gc?grace=0s", admin, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("gc: %d %s", resp.StatusCode, data)
	}
	if resp, _ := e.do(http.MethodGet, "/files/tiktoken/o200k_base.tiktoken", "", nil); resp.StatusCode != 200 {
		t.Fatalf("file lost to gc: %d", resp.StatusCode)
	}
	if resp, _ := e.do(http.MethodGet, "/pypi/pypi/files/demo-pkg/demo_pkg-1.1.0-py3-none-any.whl", "", nil); resp.StatusCode != 200 || resp.Header.Get("X-Cache") != "HIT" {
		t.Fatalf("wheel lost to gc: %d %s", resp.StatusCode, resp.Header.Get("X-Cache"))
	}
	resp, _ = e.do(http.MethodDelete, "/api/files/tiktoken/o200k_base.tiktoken", admin, nil)
	if resp.StatusCode != 204 {
		t.Fatalf("remove file: %d", resp.StatusCode)
	}
	if resp, _ := e.do(http.MethodGet, "/files/tiktoken/o200k_base.tiktoken", "", nil); resp.StatusCode != 404 {
		t.Fatalf("removed file should be 404, got %d", resp.StatusCode)
	}
}

func TestServerSideImport(t *testing.T) {
	e := newEnv(t)
	admin := e.login("admin", "admin123")
	e.do(http.MethodPost, "/api/users", admin, map[string]interface{}{"username": "dev", "email": "d@x", "password": "devpass123", "role": "user"})
	dev := e.login("dev", "devpass123")
	sha := strings.Repeat("ab", 20)
	big := strings.Repeat("w", 5000)
	hub, gets := fakeHub(t, sha, map[string]string{"config.json": `{"model_type": "gpt_oss"}`, "model.bin": big, "original/model.bin": strings.Repeat("o", 2000)})

	if resp, data := e.do(http.MethodPost, "/api/repositories/import", dev, map[string]interface{}{"source": "up/tiny"}); resp.StatusCode != 400 || !strings.Contains(string(data), "no enabled HuggingFace remote") {
		t.Fatalf("import without remote: %d %s", resp.StatusCode, data)
	}
	e.do(http.MethodPost, "/api/remotes", admin, map[string]interface{}{"name": "hub", "url": hub.URL})
	if resp, _ := e.do(http.MethodPost, "/api/repositories/import", "", map[string]interface{}{"source": "up/tiny"}); resp.StatusCode != 401 {
		t.Fatalf("anonymous import should be 401, got %d", resp.StatusCode)
	}
	// A non-admin imports into their own namespace whatever they ask for.
	resp, data := e.do(http.MethodPost, "/api/repositories/import", dev, map[string]interface{}{"source": "up/tiny", "targetNamespace": "someone-else", "targetName": "tiny-copy"})
	if resp.StatusCode != 202 {
		t.Fatalf("import: %d %s", resp.StatusCode, data)
	}
	var job map[string]interface{}
	decode(t, data, &job)
	if job["target"] != "model/dev/tiny-copy" {
		t.Fatalf("target should be forced into the caller's namespace: %v", job["target"])
	}
	job = waitDepJob(t, e, dev, job["id"].(string))
	if job["status"] != "done" {
		t.Fatalf("import job: %v", job)
	}
	res := job["result"].(map[string]interface{})
	if res["files"].(float64) != 3 || res["upstreamSha"] != sha {
		t.Fatalf("result: %v", res)
	}
	// Complete copy, served as a hosted repository with the usual routes.
	resp, data = e.do(http.MethodGet, "/api/models/dev/tiny-copy", "", nil)
	if resp.StatusCode != 200 || strings.Count(string(data), `"rfilename"`) != 3 || !strings.Contains(string(data), "Imported from hub up/tiny @ "+sha[:12]) {
		t.Fatalf("imported repo: %d %s", resp.StatusCode, data)
	}
	resp, data = e.do(http.MethodGet, "/dev/tiny-copy/resolve/main/original/model.bin", "", nil)
	if resp.StatusCode != 200 || len(data) != 2000 {
		t.Fatalf("imported nested file: %d %d", resp.StatusCode, len(data))
	}
	// Existing targets are protected unless overwrite is set; the second run reuses the cache.
	if resp, _ := e.do(http.MethodPost, "/api/repositories/import", dev, map[string]interface{}{"source": "up/tiny", "targetName": "tiny-copy"}); resp.StatusCode != 409 {
		t.Fatalf("duplicate import should be 409, got %d", resp.StatusCode)
	}
	before := atomic.LoadInt64(gets)
	resp, data = e.do(http.MethodPost, "/api/repositories/import", dev, map[string]interface{}{"source": "up/tiny", "targetName": "tiny-copy", "overwrite": true})
	decode(t, data, &job)
	job = waitDepJob(t, e, dev, job["id"].(string))
	if job["status"] != "done" || job["result"].(map[string]interface{})["reused"].(float64) != 3 || atomic.LoadInt64(gets) != before {
		t.Fatalf("overwrite should reuse cached files: %v (gets %d->%d)", job, before, atomic.LoadInt64(gets))
	}
	// Include/exclude patterns select files; a copy without the big folder.
	resp, data = e.do(http.MethodPost, "/api/repositories/import", dev, map[string]interface{}{"source": "up/tiny", "targetName": "tiny-slim", "exclude": []string{"original/*"}})
	if resp.StatusCode != 202 {
		t.Fatalf("slim import: %d %s", resp.StatusCode, data)
	}
	decode(t, data, &job)
	job = waitDepJob(t, e, dev, job["id"].(string))
	if job["status"] != "done" || job["result"].(map[string]interface{})["skipped"].(float64) != 1 || job["result"].(map[string]interface{})["files"].(float64) != 2 {
		t.Fatalf("slim import result: %v", job)
	}
	if resp, _ := e.do(http.MethodGet, "/dev/tiny-slim/resolve/main/original/model.bin", "", nil); resp.StatusCode != 404 {
		t.Fatalf("excluded file should be absent, got %d", resp.StatusCode)
	}
	if resp, data := e.do(http.MethodPost, "/api/repositories/import", dev, map[string]interface{}{"source": "up/tiny", "targetName": "tiny-none", "include": []string{"nothing/*"}}); resp.StatusCode != 202 {
		t.Fatalf("import start: %d %s", resp.StatusCode, data)
	} else {
		decode(t, data, &job)
		job = waitDepJob(t, e, dev, job["id"].(string))
		if job["status"] != "failed" || !strings.Contains(job["error"].(string), "no files match") {
			t.Fatalf("empty selection should fail: %v", job)
		}
	}
	// Cancelling a job.
	if resp, _ := e.do(http.MethodDelete, "/api/jobs/"+job["id"].(string), dev, nil); resp.StatusCode != 409 {
		t.Fatalf("cancelling a finished job should be 409, got %d", resp.StatusCode)
	}

	// Jobs are listed per target.
	resp, data = e.do(http.MethodGet, "/api/jobs?target=model/dev/tiny-copy", dev, nil)
	if resp.StatusCode != 200 || strings.Count(string(data), `"kind":"import"`) != 2 {
		t.Fatalf("jobs: %d %s", resp.StatusCode, data)
	}
}
