package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ladon/internal/config"
)

func newEnvWithScheduler(t *testing.T, tick time.Duration) (*env, string) {
	t.Helper()
	dir := t.TempDir()
	cfg := &config.Config{
		VulnGateInitiallyOff: true, TrivyPath: "/nonexistent/trivy", GrypePath: "/nonexistent/grype",
		StorageDir: dir, AuditLogDir: dir + "/audit", Host: "127.0.0.1",
		JWTSecret: "test-secret", JWTExpiry: time.Hour, AdminUser: "admin", AdminPassword: "admin123",
		AllowAnonymousRead: true, CORSAllowOrigin: "*", LFSThreshold: 1024, StorageBackend: "local", GCGrace: 24 * time.Hour, ExportSplitBytes: 2 << 30,
		SyncTick: tick,
	}
	h, err := Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &env{t: t, srv: srv, client: srv.Client()}, dir
}

func waitSync(t *testing.T, e *env, token, name string) map[string]interface{} {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		_, data := e.do(http.MethodGet, "/api/remotes/"+name+"/sync", token, nil)
		var rep map[string]interface{}
		decode(t, data, &rep)
		if rep["running"] != true && rep["finishedAt"] != nil {
			return rep
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("sync of %s did not finish", name)
	return nil
}

func TestRemoteSyncNowAndSchedule(t *testing.T) {
	e, dir := newEnvWithScheduler(t, 200*time.Millisecond)
	admin := e.login("admin", "admin123")
	e.do(http.MethodPost, "/api/users", admin, map[string]interface{}{"username": "dev", "email": "d@x", "password": "devpass123", "role": "user"})
	dev := e.login("dev", "devpass123")

	// --- APT upstream whose indexes change between versions ------------------
	var mu sync.Mutex
	version := "1"
	var upstreamHits int64
	index := func(w http.ResponseWriter, r *http.Request, body string) {
		mu.Lock()
		v := version
		mu.Unlock()
		atomic.AddInt64(&upstreamHits, 1)
		w.Header().Set("ETag", `"v`+v+`"`)
		if r.Header.Get("If-None-Match") == `"v`+v+`"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Write([]byte(body + " v" + v + "\n"))
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/ubuntu/dists/jammy/InRelease", func(w http.ResponseWriter, r *http.Request) { index(w, r, "Suite: jammy") })
	mux.HandleFunc("/ubuntu/dists/jammy/main/binary-amd64/Packages", func(w http.ResponseWriter, r *http.Request) { index(w, r, "Package: hello") })
	mux.HandleFunc("/ubuntu/pool/main/h/hello/hello_1.0_amd64.deb", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&upstreamHits, 1)
		w.Write([]byte("deb-bytes"))
	})
	up := httptest.NewServer(mux)
	defer up.Close()

	// Long TTL: lazy refresh must not kick in during the test.
	resp, data := e.do(http.MethodPost, "/api/remotes", admin, map[string]interface{}{"name": "ubuntu", "type": "apt", "url": up.URL + "/ubuntu", "metadataTTL": 3600, "syncInterval": 30})
	if resp.StatusCode != 400 {
		t.Fatalf("sync interval below 60s should be 400, got %d %s", resp.StatusCode, data)
	}
	resp, data = e.do(http.MethodPost, "/api/remotes", admin, map[string]interface{}{"name": "ubuntu", "type": "apt", "url": up.URL + "/ubuntu", "metadataTTL": 3600})
	if resp.StatusCode != 201 {
		t.Fatalf("create apt remote: %d %s", resp.StatusCode, data)
	}
	for _, p := range []string{"/apt/ubuntu/dists/jammy/InRelease", "/apt/ubuntu/dists/jammy/main/binary-amd64/Packages", "/apt/ubuntu/pool/main/h/hello/hello_1.0_amd64.deb"} {
		if resp, _ := e.do(http.MethodGet, p, "", nil); resp.StatusCode != 200 {
			t.Fatalf("prime %s: %d", p, resp.StatusCode)
		}
	}
	mu.Lock()
	version = "2"
	mu.Unlock()
	resp, data = e.do(http.MethodGet, "/apt/ubuntu/dists/jammy/InRelease", "", nil)
	if resp.Header.Get("X-Cache") != "HIT" || !strings.Contains(string(data), "v1") {
		t.Fatalf("within the TTL the old index is served: %s %q", resp.Header.Get("X-Cache"), data)
	}

	// Admin only.
	if resp, _ := e.do(http.MethodPost, "/api/remotes/ubuntu/sync", dev, nil); resp.StatusCode != 403 {
		t.Fatalf("non-admin sync should be 403, got %d", resp.StatusCode)
	}
	if resp, _ := e.do(http.MethodPost, "/api/remotes/ubuntu/sync", "", nil); resp.StatusCode != 401 {
		t.Fatalf("anonymous sync should be 401, got %d", resp.StatusCode)
	}
	if resp, _ := e.do(http.MethodPost, "/api/remotes/nope/sync", admin, nil); resp.StatusCode != 404 {
		t.Fatalf("unknown remote should be 404, got %d", resp.StatusCode)
	}

	// Sync now: both indexes are updated, the pool file is left alone.
	before := atomic.LoadInt64(&upstreamHits)
	resp, data = e.do(http.MethodPost, "/api/remotes/ubuntu/sync", admin, nil)
	if resp.StatusCode != 202 || !strings.Contains(string(data), `"running":true`) {
		t.Fatalf("sync now: %d %s", resp.StatusCode, data)
	}
	rep := waitSync(t, e, admin, "ubuntu")
	if rep["trigger"] != "manual" || rep["checked"].(float64) != 2 || rep["updated"].(float64) != 2 || rep["failed"].(float64) != 0 {
		t.Fatalf("apt sync report: %v", rep)
	}
	if atomic.LoadInt64(&upstreamHits)-before != 2 {
		t.Fatalf("sync should touch exactly the two indexes, got %d upstream hits", atomic.LoadInt64(&upstreamHits)-before)
	}
	resp, data = e.do(http.MethodGet, "/apt/ubuntu/dists/jammy/InRelease", "", nil)
	if resp.Header.Get("X-Cache") != "HIT" || !strings.Contains(string(data), "v2") {
		t.Fatalf("after sync the new index is served from cache: %s %q", resp.Header.Get("X-Cache"), data)
	}
	resp, data = e.do(http.MethodGet, "/apt/ubuntu/dists/jammy/main/binary-amd64/Packages", "", nil)
	if !strings.Contains(string(data), "v2") {
		t.Fatalf("Packages not refreshed: %q", data)
	}
	// Nothing changed: conditional requests report unchanged.
	e.do(http.MethodPost, "/api/remotes/ubuntu/sync", admin, nil)
	rep = waitSync(t, e, admin, "ubuntu")
	if rep["unchanged"].(float64) != 2 || rep["updated"].(float64) != 0 {
		t.Fatalf("second apt sync: %v", rep)
	}
	// The report is part of the remote listing.
	resp, data = e.do(http.MethodGet, "/api/remotes", admin, nil)
	if !strings.Contains(string(data), `"sync":{`) || !strings.Contains(string(data), `"unchanged":2`) {
		t.Fatalf("remote view lacks sync report: %s", data)
	}

	// --- schedule: a remote whose last run is older than its interval is due --
	resp, data = e.do(http.MethodPut, "/api/remotes/ubuntu", admin, map[string]interface{}{"syncInterval": 60})
	if resp.StatusCode != 200 || !strings.Contains(string(data), `"syncInterval":60`) || !strings.Contains(string(data), `"nextAt":`) {
		t.Fatalf("set schedule: %d %s", resp.StatusCode, data)
	}
	// Backdate the last run so the scheduler considers it due.
	reportPath := filepath.Join(dir, "remotes", "ubuntu", "sync.json")
	raw, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	var saved map[string]interface{}
	decode(t, raw, &saved)
	saved["finishedAt"] = time.Now().Add(-2 * time.Minute).UTC().Format(time.RFC3339Nano)
	raw, _ = json.Marshal(saved)
	os.WriteFile(reportPath, raw, 0o644)
	mu.Lock()
	version = "3"
	mu.Unlock()
	deadline := time.Now().Add(10 * time.Second)
	var scheduled map[string]interface{}
	for time.Now().Before(deadline) {
		_, data = e.do(http.MethodGet, "/api/remotes/ubuntu/sync", admin, nil)
		decode(t, data, &scheduled)
		if scheduled["trigger"] == "scheduled" && scheduled["running"] != true && scheduled["finishedAt"] != nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if scheduled["trigger"] != "scheduled" || scheduled["updated"].(float64) != 2 {
		t.Fatalf("scheduled sync did not run: %v", scheduled)
	}
	resp, data = e.do(http.MethodGet, "/apt/ubuntu/dists/jammy/InRelease", "", nil)
	if !strings.Contains(string(data), "v3") {
		t.Fatalf("scheduled sync did not refresh the index: %q", data)
	}
	// Not due again straight away.
	time.Sleep(500 * time.Millisecond)
	_, data = e.do(http.MethodGet, "/api/remotes/ubuntu/sync", admin, nil)
	decode(t, data, &scheduled)
	if scheduled["running"] == true {
		t.Fatalf("sync should not run again before the interval elapsed")
	}

	// --- model remote: changed upstream commit, cached files re-downloaded ----
	var hubMu sync.Mutex
	hubSha := strings.Repeat("aa", 20)
	hubFiles := map[string]string{"config.json": `{"v":1}`, "weights.bin": strings.Repeat("w", 2000)}
	var hubGets int64
	hmux := http.NewServeMux()
	hmux.HandleFunc("/api/models/up/tiny", func(w http.ResponseWriter, r *http.Request) {
		hubMu.Lock()
		defer hubMu.Unlock()
		sibs := []map[string]interface{}{}
		for name, content := range hubFiles {
			sibs = append(sibs, map[string]interface{}{"rfilename": name, "size": len(content)})
		}
		json.NewEncoder(w).Encode(map[string]interface{}{"id": "up/tiny", "sha": hubSha, "siblings": sibs, "lastModified": "2026-01-02T03:04:05.000Z"})
	})
	hmux.HandleFunc("/up/tiny/resolve/", func(w http.ResponseWriter, r *http.Request) {
		hubMu.Lock()
		defer hubMu.Unlock()
		parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/up/tiny/resolve/"), "/", 2)
		if len(parts) != 2 || parts[0] != hubSha {
			http.NotFound(w, r)
			return
		}
		content, ok := hubFiles[parts[1]]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodGet {
			atomic.AddInt64(&hubGets, 1)
		}
		http.ServeContent(w, r, parts[1], time.Time{}, strings.NewReader(content))
	})
	hub := httptest.NewServer(hmux)
	defer hub.Close()
	resp, data = e.do(http.MethodPost, "/api/remotes", admin, map[string]interface{}{"name": "hub", "url": hub.URL, "metadataTTL": 3600, "syncPrefetch": true})
	if resp.StatusCode != 201 {
		t.Fatalf("create hub remote: %d %s", resp.StatusCode, data)
	}
	if resp, _ := e.do(http.MethodGet, "/up/tiny/resolve/main/config.json", "", nil); resp.StatusCode != 200 {
		t.Fatalf("prime hub: %d", resp.StatusCode)
	}
	hubMu.Lock()
	hubSha = strings.Repeat("bb", 20)
	hubFiles["config.json"] = `{"v":2}`
	hubMu.Unlock()
	resp, data = e.do(http.MethodGet, "/up/tiny/resolve/main/config.json", "", nil)
	if string(data) != `{"v":1}` {
		t.Fatalf("within the TTL the old file is served: %q", data)
	}
	before = atomic.LoadInt64(&hubGets)
	e.do(http.MethodPost, "/api/remotes/hub/sync", admin, nil)
	rep = waitSync(t, e, admin, "hub")
	if rep["checked"].(float64) != 1 || rep["updated"].(float64) != 1 || rep["prefetched"].(float64) != 1 || rep["failed"].(float64) != 0 {
		t.Fatalf("hub sync report: %v", rep)
	}
	if atomic.LoadInt64(&hubGets)-before != 1 {
		t.Fatalf("prefetch should re-download only the previously cached file, got %d gets", atomic.LoadInt64(&hubGets)-before)
	}
	resp, data = e.do(http.MethodGet, "/up/tiny/resolve/main/config.json", "", nil)
	if string(data) != `{"v":2}` || resp.Header.Get("X-Cache") != "HIT" || resp.Header.Get("X-Repo-Commit") != hubSha {
		t.Fatalf("after sync: %q cache=%s commit=%s", data, resp.Header.Get("X-Cache"), resp.Header.Get("X-Repo-Commit"))
	}

	// Offline remotes refuse to sync.
	e.do(http.MethodPut, "/api/remotes/hub", admin, map[string]interface{}{"offline": true})
	if resp, data := e.do(http.MethodPost, "/api/remotes/hub/sync", admin, nil); resp.StatusCode != 400 || !strings.Contains(string(data), "offline") {
		t.Fatalf("offline sync should be 400: %d %s", resp.StatusCode, data)
	}
}
