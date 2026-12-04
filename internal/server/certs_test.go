package server

import (
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ladon/internal/certs"
	"ladon/internal/config"
)

// TestCustomCATrust: a remote behind TLS with a private CA works once the CA
// is placed in the HF_CA_CERTS directory, also when it arrives after startup.
func TestCustomCATrust(t *testing.T) {
	certs.CheckInterval = 0
	t.Cleanup(func() { certs.CheckInterval = 30 * time.Second })
	caDir := t.TempDir()
	dir := t.TempDir()
	cfg := &config.Config{
		VulnGateInitiallyOff: true, TrivyPath: "/nonexistent/trivy", GrypePath: "/nonexistent/grype",
		StorageDir: dir, AuditLogDir: dir + "/audit", Host: "127.0.0.1",
		JWTSecret: "test-secret", JWTExpiry: time.Hour, AdminUser: "admin", AdminPassword: "admin123",
		AllowAnonymousRead: true, CORSAllowOrigin: "*", LFSThreshold: 1024, StorageBackend: "local", GCGrace: 24 * time.Hour, ExportSplitBytes: 2 << 30,
		CACerts: []string{caDir},
	}
	h, err := Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	e := &env{t: t, srv: srv, client: srv.Client()}
	admin := e.login("admin", "admin123")

	// An HTTPS upstream with httptest's self-signed certificate.
	hub := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/models/up/tiny" {
			w.Write([]byte(`{"id":"up/tiny","sha":"` + strings.Repeat("ab", 20) + `","siblings":[{"rfilename":"config.json","size":2}]}`))
			return
		}
		w.Write([]byte("{}"))
	}))
	t.Cleanup(hub.Close)

	resp, data := e.do(http.MethodPost, "/api/remotes", admin, map[string]interface{}{"name": "hub", "url": hub.URL, "metadataTTL": 1})
	if resp.StatusCode != 201 {
		t.Fatalf("create remote: %d %s", resp.StatusCode, data)
	}
	// Not trusted yet: the upstream is unreachable (502/404), nothing cached.
	resp, _ = e.do(http.MethodGet, "/up/tiny/resolve/main/config.json", "", nil)
	if resp.StatusCode == 200 {
		t.Fatalf("upstream with an unknown CA must not be trusted")
	}
	resp, data = e.do(http.MethodGet, "/api/system/certificates", admin, nil)
	if resp.StatusCode != 200 || !strings.Contains(string(data), `"certificates":[]`) || !strings.Contains(string(data), caDir) {
		t.Fatalf("certificates before: %d %s", resp.StatusCode, data)
	}
	if resp, _ := e.do(http.MethodGet, "/api/system/certificates", "", nil); resp.StatusCode != 401 {
		t.Fatalf("certificates should be admin only, got %d", resp.StatusCode)
	}

	// The CA arrives later (as a Secret mount would) and is picked up live.
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: hub.Certificate().Raw})
	if err := os.WriteFile(filepath.Join(caDir, "hub-ca.crt"), caPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond) // metadata TTL so the remote retries the upstream
	resp, data = e.do(http.MethodGet, "/up/tiny/resolve/main/config.json", "", nil)
	if resp.StatusCode != 200 || string(data) != "{}" {
		t.Fatalf("after trusting the CA: %d %s", resp.StatusCode, data)
	}
	resp, data = e.do(http.MethodGet, "/api/system/certificates", admin, nil)
	if !strings.Contains(string(data), `"source":"`+filepath.Join(caDir, "hub-ca.crt")+`"`) || !strings.Contains(string(data), `"isCA":`) {
		t.Fatalf("certificates after: %s", data)
	}
}
