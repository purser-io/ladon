package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ladon/internal/config"
)

// TestUIRoutesServeTheApp guards against API routes shadowing pages of the
// web UI when the server hosts it: opening or reloading any client-side
// route must return index.html, not JSON.
func TestUIRoutesServeTheApp(t *testing.T) {
	static := t.TempDir()
	if err := os.WriteFile(filepath.Join(static, "index.html"), []byte("<!doctype html><div id=\"root\"></div>"), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	h, err := Build(&config.Config{
		VulnGateInitiallyOff: true, TrivyPath: "/nonexistent/trivy", GrypePath: "/nonexistent/grype",
		StorageDir: dir, AuditLogDir: dir + "/audit", Host: "127.0.0.1", StaticDir: static,
		JWTSecret: "test-secret", JWTExpiry: time.Hour, AdminUser: "admin", AdminPassword: "admin123",
		AllowAnonymousRead: true, CORSAllowOrigin: "*", LFSThreshold: 1024, StorageBackend: "local", GCGrace: 24 * time.Hour, ExportSplitBytes: 2 << 30,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	// Every route the React router knows (see frontend/src/App.tsx).
	for _, p := range []string{"/", "/settings", "/repositories", "/repositories/model/acme/m", "/models", "/models/acme/m", "/apt", "/apt/internal"} {
		resp, err := http.Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || !strings.Contains(string(body), `id="root"`) {
			t.Errorf("%s: expected the web UI, got %d %q", p, resp.StatusCode, string(body)[:min(len(body), 80)])
		}
	}
	// The settings API is still there under /api.
	resp, _ := http.Get(srv.URL + "/api/settings")
	if resp.StatusCode != 401 {
		t.Errorf("/api/settings without a token should be 401, got %d", resp.StatusCode)
	}
}
