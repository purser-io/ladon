package server

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAPTMirrorRemoteAPI(t *testing.T) {
	e := newEnv(t)
	admin := e.login("admin", "admin123")
	deb := []byte("container-toolkit-deb")
	sum := sha256.Sum256(deb)
	idx := fmt.Sprintf("Package: nvidia-container-toolkit\nVersion: 1.17.0-1\nArchitecture: amd64\nFilename: ./amd64/nvidia-container-toolkit_1.17.0-1_amd64.deb\nSize: %d\nSHA256: %s\n\n", len(deb), hex.EncodeToString(sum[:]))
	var gzbuf bytes.Buffer
	zw := gzip.NewWriter(&gzbuf)
	zw.Write([]byte(idx))
	zw.Close()
	h := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	release := fmt.Sprintf("Origin: test\nSHA256:\n %s %d Packages.gz\n", h(gzbuf.Bytes()), gzbuf.Len())
	files := map[string][]byte{
		"/stable/deb/amd64/Release":                                           []byte(release),
		"/stable/deb/amd64/InRelease":                                         []byte("signed\n" + release),
		"/stable/deb/amd64/Packages.gz":                                       gzbuf.Bytes(),
		"/stable/deb/amd64/amd64/nvidia-container-toolkit_1.17.0-1_amd64.deb": deb,
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if b, ok := files[r.URL.Path]; ok {
			w.Write(b)
			return
		}
		http.NotFound(w, r)
	}))
	defer up.Close()

	// Validation goes through the API.
	resp, data := e.do(http.MethodPost, "/api/remotes", admin, map[string]interface{}{"name": "bad", "type": "huggingface", "url": up.URL, "mirror": map[string]interface{}{"suites": []string{"noble"}}})
	if resp.StatusCode != 400 || !strings.Contains(string(data), "mirror") {
		t.Fatalf("mirror on a hub remote should be 400: %d %s", resp.StatusCode, data)
	}
	resp, data = e.do(http.MethodPost, "/api/remotes", admin, map[string]interface{}{
		"name": "nvidia-ctk", "type": "apt", "url": up.URL + "/stable/deb", "syncInterval": 86400,
		"mirror": map[string]interface{}{"suites": []string{"amd64"}, "flat": true},
	})
	if resp.StatusCode != 201 || !strings.Contains(string(data), `"flat":true`) || !strings.Contains(string(data), `"architectures":["amd64"]`) {
		t.Fatalf("create mirror remote: %d %s", resp.StatusCode, data)
	}
	resp, data = e.do(http.MethodPost, "/api/remotes/nvidia-ctk/sync", admin, nil)
	if resp.StatusCode != 202 {
		t.Fatalf("sync: %d %s", resp.StatusCode, data)
	}
	rep := waitSync(t, e, admin, "nvidia-ctk")
	m, _ := rep["mirror"].(map[string]interface{})
	if rep["error"] != nil || m == nil || m["downloaded"].(float64) != 1 || m["packages"].(float64) != 1 {
		t.Fatalf("sync report: %v", rep)
	}
	for _, p := range []string{"/apt/nvidia-ctk/amd64/InRelease", "/apt/nvidia-ctk/amd64/Packages.gz", "/apt/nvidia-ctk/amd64/amd64/nvidia-container-toolkit_1.17.0-1_amd64.deb"} {
		resp, _ := e.do(http.MethodGet, p, "", nil)
		if resp.StatusCode != 200 || resp.Header.Get("X-Cache") != "HIT" {
			t.Fatalf("%s: %d %s", p, resp.StatusCode, resp.Header.Get("X-Cache"))
		}
	}
	// The APT page's listing shows the mirror with its sync summary.
	resp, data = e.do(http.MethodGet, "/api/apt/repos", "", nil)
	if resp.StatusCode != 200 || !strings.Contains(string(data), `"name":"nvidia-ctk"`) || !strings.Contains(string(data), `"packages":1`) || !strings.Contains(string(data), `"flat":true`) {
		t.Fatalf("apt listing should include the mirror and its sync summary: %d %s", resp.StatusCode, data)
	}
	// Turning mirroring off: an empty suites list.
	resp, data = e.do(http.MethodPut, "/api/remotes/nvidia-ctk", admin, map[string]interface{}{"mirror": map[string]interface{}{"suites": []string{}}})
	if resp.StatusCode != 200 || !strings.Contains(string(data), `"mirror":null`) {
		t.Fatalf("disable mirror: %d %s", resp.StatusCode, data)
	}
}
