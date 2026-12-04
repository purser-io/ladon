package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The gate's HTTP surface: admin only, off by default, and fail-closed
// once enabled while no scanner can produce a verdict.
func TestVulnerabilityGateOverHTTP(t *testing.T) {
	e := newEnv(t)
	admin := e.login("admin", "admin123")
	mux := http.NewServeMux()
	deb := bytes.Repeat([]byte("d"), 3000)
	debSum := sha256.Sum256(deb)
	packages := fmt.Sprintf("Package: hello\nVersion: 1.0\nArchitecture: amd64\nFilename: pool/main/h/hello/hello_1.0_amd64.deb\nSize: %d\nSHA256: %x\n\n", len(deb), debSum)
	pkgSum := sha256.Sum256([]byte(packages))
	release := fmt.Sprintf("Origin: Ubuntu\nLabel: Ubuntu\nSuite: jammy\nCodename: jammy\nVersion: 22.04\nSHA256:\n %x %d main/binary-amd64/Packages\n", pkgSum, len(packages))
	mux.HandleFunc("/ubuntu/dists/jammy/InRelease", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(release)) })
	mux.HandleFunc("/ubuntu/dists/jammy/main/binary-amd64/Packages", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(packages)) })
	mux.HandleFunc("/ubuntu/pool/main/h/hello/hello_1.0_amd64.deb", func(w http.ResponseWriter, r *http.Request) { w.Write(deb) })
	up := httptest.NewServer(mux)
	defer up.Close()
	if resp, data := e.do(http.MethodPost, "/api/remotes", admin, map[string]interface{}{"name": "ubuntu", "type": "apt", "url": up.URL + "/ubuntu"}); resp.StatusCode != 201 {
		t.Fatalf("create remote: %d %s", resp.StatusCode, data)
	}
	const debPath = "/apt/ubuntu/pool/main/h/hello/hello_1.0_amd64.deb"
	// The client runs apt-get update first.
	if resp, _ := e.do(http.MethodGet, "/apt/ubuntu/dists/jammy/InRelease", "", nil); resp.StatusCode != 200 {
		t.Fatalf("InRelease: %d", resp.StatusCode)
	}

	for _, path := range []string{"/api/vulnerabilities", "/api/vulnerabilities/policy", "/api/vulnerabilities/events", "/v1/vulnerabilities"} {
		if resp, _ := e.do(http.MethodGet, path, "", nil); resp.StatusCode != 401 {
			t.Fatalf("%s without a token: %d", path, resp.StatusCode)
		}
	}
	resp, data := e.do(http.MethodGet, "/api/vulnerabilities", admin, nil)
	var ov struct {
		Policy   map[string]interface{} `json:"policy"`
		Scanners struct {
			Ready    bool   `json:"ready"`
			Problem  string `json:"problem"`
			Scanners []struct {
				Name      string `json:"name"`
				Available bool   `json:"available"`
			} `json:"scanners"`
		} `json:"scanners"`
		Remotes []struct {
			Name  string `json:"name"`
			Gated bool   `json:"gated"`
		} `json:"remotes"`
	}
	if resp.StatusCode != 200 || json.Unmarshal(data, &ov) != nil {
		t.Fatalf("overview: %d %s", resp.StatusCode, data)
	}
	if ov.Policy["enabled"] != false || ov.Policy["mode"] != "enforce" || len(ov.Scanners.Scanners) != 2 || ov.Scanners.Ready {
		t.Fatalf("the gate ships off, strict, with both scanners known: %s", data)
	}
	// Off: packages flow as before.
	if resp, _ := e.do(http.MethodGet, debPath, "", nil); resp.StatusCode != 200 {
		t.Fatalf("gate off: %d", resp.StatusCode)
	}

	if resp, data := e.do(http.MethodPut, "/api/vulnerabilities/policy", admin, map[string]interface{}{"enabled": true, "severities": []string{"low"}}); resp.StatusCode != 400 {
		t.Fatalf("invalid policy accepted: %d %s", resp.StatusCode, data)
	}
	resp, data = e.do(http.MethodPut, "/api/vulnerabilities/policy", admin, map[string]interface{}{"enabled": true})
	if resp.StatusCode != 200 || !strings.Contains(string(data), `"severities":["critical","high"]`) || !strings.Contains(string(data), `"updatedBy":"admin"`) {
		t.Fatalf("enable: %d %s", resp.StatusCode, data)
	}
	// On, but no scanner is installed here: no verdict, so no package.
	resp, data = e.do(http.MethodGet, debPath, "", nil)
	if resp.StatusCode != 503 || resp.Header.Get("X-Ladon-Blocked") == "" || resp.Header.Get("Retry-After") == "" || !strings.Contains(string(data), "not installed") {
		t.Fatalf("fail closed: %d %v %s", resp.StatusCode, resp.Header, data)
	}
	// Indexes are not gated.
	if resp, _ := e.do(http.MethodGet, "/apt/ubuntu/dists/jammy/InRelease", "", nil); resp.StatusCode != 200 {
		t.Fatalf("InRelease: %d", resp.StatusCode)
	}
	if resp, _ := e.do(http.MethodPost, "/api/vulnerabilities/rescan", admin, nil); resp.StatusCode != 202 {
		t.Fatalf("rescan: %d", resp.StatusCode)
	}
	// A package no index lists has no verdict either, whatever the scanners.
	if resp, data := e.do(http.MethodGet, "/apt/ubuntu/pool/main/n/nope/nope_1_amd64.deb", "", nil); resp.StatusCode != 503 && resp.StatusCode != 403 {
		t.Fatalf("unlisted package: %d %s", resp.StatusCode, data)
	}
	// Fail-open and exemptions are explicit choices.
	if resp, _ := e.do(http.MethodPut, "/api/vulnerabilities/policy", admin, map[string]interface{}{"enabled": true, "failOpen": true}); resp.StatusCode != 200 {
		t.Fatal("fail-open policy")
	}
	if resp, _ := e.do(http.MethodGet, debPath, "", nil); resp.StatusCode != 200 {
		t.Fatalf("fail open: %d", resp.StatusCode)
	}
	if resp, _ := e.do(http.MethodPut, "/api/vulnerabilities/policy", admin, map[string]interface{}{"enabled": true, "exemptRemotes": []string{"ubuntu"}}); resp.StatusCode != 200 {
		t.Fatal("exempt policy")
	}
	if resp, _ := e.do(http.MethodGet, debPath, "", nil); resp.StatusCode != 200 {
		t.Fatalf("exempt remote: %d", resp.StatusCode)
	}
	resp, data = e.do(http.MethodGet, "/api/vulnerabilities/remotes/ubuntu/blocked", admin, nil)
	if resp.StatusCode != 200 || !strings.Contains(string(data), `"items":[]`) {
		t.Fatalf("blocked list: %d %s", resp.StatusCode, data)
	}
}
