package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/openpgp"
	"golang.org/x/crypto/openpgp/clearsign"
	"ladon/internal/config"
)

type env struct {
	t      *testing.T
	srv    *httptest.Server
	client *http.Client
}

func newEnv(t *testing.T) *env {
	t.Helper()
	cfg := &config.Config{
		StorageDir:         t.TempDir(),
		Host:               "127.0.0.1",
		Port:               0,
		JWTSecret:          "test-secret",
		JWTExpiry:          time.Hour,
		AdminUser:          "admin",
		AdminPassword:      "admin123",
		AllowAnonymousRead: true,
		CORSAllowOrigin:    "*",
		LFSThreshold:       1024,
		GCGrace:            24 * time.Hour,
		ExportSplitBytes:   2 << 30,
		// Tests must not depend on scanners that happen to be installed.
		TrivyPath: "/nonexistent/trivy",
		GrypePath: "/nonexistent/grype",
		// Without scanners the gate would refuse every package; the gate
		// itself is covered by its own tests.
		VulnGateInitiallyOff: true,
	}
	cfg.AuditLogDir = cfg.StorageDir + "/audit"
	cfg.StorageBackend = "local"
	if ep := os.Getenv("HF_TEST_S3_ENDPOINT"); ep != "" {
		cfg.StorageBackend = "s3"
		cfg.S3Endpoint = ep
		cfg.S3Bucket = os.Getenv("HF_TEST_S3_BUCKET")
		if cfg.S3Bucket == "" {
			cfg.S3Bucket = "ladon-test"
		}
		cfg.S3Prefix = fmt.Sprintf("t%d/", time.Now().UnixNano())
		cfg.S3AccessKey = os.Getenv("HF_TEST_S3_ACCESS_KEY")
		cfg.S3SecretKey = os.Getenv("HF_TEST_S3_SECRET_KEY")
		cfg.S3Region = "us-east-1"
		cfg.S3PathStyle = true
		cfg.S3CacheDir = cfg.StorageDir + "/cache"
		cfg.S3CacheReads = true
	}
	h, err := Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &env{t: t, srv: srv, client: srv.Client()}
}

func (e *env) do(method, path, token string, body interface{}, headers ...string) (*http.Response, []byte) {
	e.t.Helper()
	var rdr io.Reader
	contentType := "application/json"
	switch b := body.(type) {
	case nil:
	case []byte:
		rdr = bytes.NewReader(b)
		contentType = "application/octet-stream"
	case string:
		rdr = strings.NewReader(b)
		contentType = "application/x-ndjson"
	default:
		raw, _ := json.Marshal(b)
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, e.srv.URL+path, rdr)
	if err != nil {
		e.t.Fatal(err)
	}
	if rdr != nil {
		req.Header.Set("Content-Type", contentType)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := e.client.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp, data
}

func (e *env) login(user, pass string) string {
	e.t.Helper()
	resp, data := e.do(http.MethodPost, "/api/login", "", map[string]string{"username": user, "password": pass})
	if resp.StatusCode != 200 {
		e.t.Fatalf("login %s failed: %d %s", user, resp.StatusCode, data)
	}
	var out struct {
		Token string `json:"token"`
	}
	json.Unmarshal(data, &out)
	return out.Token
}

func decode(t *testing.T, data []byte, v interface{}) {
	t.Helper()
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatalf("decode %s: %v", data, err)
	}
}

func TestHealthAndWhoami(t *testing.T) {
	e := newEnv(t)
	resp, data := e.do(http.MethodGet, "/health", "", nil)
	if resp.StatusCode != 200 || !strings.Contains(string(data), `"healthy"`) {
		t.Fatalf("health: %d %s", resp.StatusCode, data)
	}
	resp, _ = e.do(http.MethodGet, "/api/whoami-v2", "", nil)
	if resp.StatusCode != 401 {
		t.Fatalf("anonymous whoami should be 401, got %d", resp.StatusCode)
	}
	resp, _ = e.do(http.MethodGet, "/api/whoami-v2", "garbage", nil)
	if resp.StatusCode != 401 {
		t.Fatalf("bad token whoami should be 401, got %d", resp.StatusCode)
	}
	tok := e.login("admin", "admin123")
	resp, data = e.do(http.MethodGet, "/api/whoami-v2", tok, nil)
	var who map[string]interface{}
	decode(t, data, &who)
	if resp.StatusCode != 200 || who["name"] != "admin" || who["type"] != "user" {
		t.Fatalf("whoami: %d %s", resp.StatusCode, data)
	}
	resp, _ = e.do(http.MethodGet, "/metrics", "", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("prometheus endpoint: %d", resp.StatusCode)
	}
}

func TestRepoLifecycleViaHuggingFaceAPI(t *testing.T) {
	e := newEnv(t)
	tok := e.login("admin", "admin123")

	// Anonymous writes are rejected.
	resp, _ := e.do(http.MethodPost, "/api/repos/create", "", map[string]string{"name": "x", "type": "model"})
	if resp.StatusCode != 401 {
		t.Fatalf("anonymous create should be 401, got %d", resp.StatusCode)
	}

	resp, data := e.do(http.MethodPost, "/api/repos/create", tok, map[string]interface{}{"name": "bert", "organization": "acme", "type": "model"})
	if resp.StatusCode != 200 {
		t.Fatalf("create: %d %s", resp.StatusCode, data)
	}
	var created map[string]interface{}
	decode(t, data, &created)
	if created["id"] != "acme/bert" || !strings.HasSuffix(created["url"].(string), "/acme/bert") {
		t.Fatalf("unexpected create response %s", data)
	}
	resp, _ = e.do(http.MethodPost, "/api/repos/create", tok, map[string]interface{}{"name": "acme/bert", "type": "model"})
	if resp.StatusCode != 409 {
		t.Fatalf("duplicate create should be 409, got %d", resp.StatusCode)
	}

	// Preupload: small text file is regular, big one is lfs.
	resp, data = e.do(http.MethodPost, "/api/models/acme/bert/preupload/main", tok, map[string]interface{}{
		"files": []map[string]interface{}{
			{"path": "README.md", "size": 10, "sample": base64.StdEncoding.EncodeToString([]byte("# hi"))},
			{"path": "model.bin", "size": 4096, "sample": ""},
		},
	})
	var pre struct {
		Files []struct {
			Path       string `json:"path"`
			UploadMode string `json:"uploadMode"`
		} `json:"files"`
	}
	decode(t, data, &pre)
	if resp.StatusCode != 200 || pre.Files[0].UploadMode != "regular" || pre.Files[1].UploadMode != "lfs" {
		t.Fatalf("preupload: %d %s", resp.StatusCode, data)
	}

	// LFS batch + upload + verify.
	big := bytes.Repeat([]byte("w"), 4096)
	sum := sha256.Sum256(big)
	oid := hex.EncodeToString(sum[:])
	resp, data = e.do(http.MethodPost, "/acme/bert.git/info/lfs/objects/batch", tok, map[string]interface{}{
		"operation": "upload", "transfers": []string{"basic"},
		"objects": []map[string]interface{}{{"oid": oid, "size": len(big)}},
	})
	var batch struct {
		Objects []struct {
			Actions map[string]struct {
				Href string `json:"href"`
			} `json:"actions"`
		} `json:"objects"`
	}
	decode(t, data, &batch)
	if resp.StatusCode != 200 || batch.Objects[0].Actions["upload"].Href == "" {
		t.Fatalf("batch: %d %s", resp.StatusCode, data)
	}
	href := strings.TrimPrefix(batch.Objects[0].Actions["upload"].Href, e.srv.URL)
	resp, _ = e.do(http.MethodPut, "/api/lfs/upload/"+oid, "", big)
	if resp.StatusCode != 401 {
		t.Fatalf("lfs upload without grant should be 401, got %d", resp.StatusCode)
	}
	// Like a pre-signed URL: no Authorization header, grant in the link.
	resp, data = e.do(http.MethodPut, href, "", big)
	if resp.StatusCode != 200 {
		t.Fatalf("lfs upload: %d %s", resp.StatusCode, data)
	}
	verifyHref := strings.TrimPrefix(batch.Objects[0].Actions["verify"].Href, e.srv.URL)
	resp, _ = e.do(http.MethodPost, verifyHref, "", map[string]interface{}{"oid": oid, "size": len(big)})
	if resp.StatusCode != 200 {
		t.Fatalf("verify via grant: %d", resp.StatusCode)
	}
	resp, _ = e.do(http.MethodPut, "/api/lfs/upload/"+strings.Repeat("0", 64), tok, big)
	if resp.StatusCode != 400 {
		t.Fatalf("mismatched oid should be 400, got %d", resp.StatusCode)
	}
	resp, _ = e.do(http.MethodPost, "/api/lfs/verify", tok, map[string]interface{}{"oid": oid, "size": len(big)})
	if resp.StatusCode != 200 {
		t.Fatalf("verify: %d", resp.StatusCode)
	}
	// Second batch reports the object as present (no actions).
	resp, data = e.do(http.MethodPost, "/acme/bert.git/info/lfs/objects/batch", tok, map[string]interface{}{
		"operation": "upload", "objects": []map[string]interface{}{{"oid": oid, "size": len(big)}},
	})
	var again struct {
		Objects []struct {
			Actions map[string]interface{} `json:"actions"`
		} `json:"objects"`
	}
	decode(t, data, &again)
	if len(again.Objects[0].Actions) != 0 {
		t.Fatalf("expected no actions for existing object: %s", data)
	}

	// Commit with a regular file and the LFS file.
	readme := base64.StdEncoding.EncodeToString([]byte("# hi there"))
	ndjson := strings.Join([]string{
		`{"key":"header","value":{"summary":"initial","description":""}}`,
		fmt.Sprintf(`{"key":"file","value":{"path":"README.md","content":"%s","encoding":"base64"}}`, readme),
		fmt.Sprintf(`{"key":"lfsFile","value":{"path":"model.bin","algo":"sha256","oid":"%s","size":%d}}`, oid, len(big)),
	}, "\n")
	resp, data = e.do(http.MethodPost, "/api/models/acme/bert/commit/main", tok, ndjson)
	var commit struct {
		CommitOid string `json:"commitOid"`
		CommitURL string `json:"commitUrl"`
	}
	decode(t, data, &commit)
	if resp.StatusCode != 200 || len(commit.CommitOid) != 40 {
		t.Fatalf("commit: %d %s", resp.StatusCode, data)
	}

	// Repo info has siblings and sha.
	resp, data = e.do(http.MethodGet, "/api/models/acme/bert", "", nil)
	var info struct {
		Sha      string `json:"sha"`
		Siblings []struct {
			Rfilename string `json:"rfilename"`
		} `json:"siblings"`
	}
	decode(t, data, &info)
	if resp.StatusCode != 200 || info.Sha != commit.CommitOid || len(info.Siblings) != 2 {
		t.Fatalf("info: %d %s", resp.StatusCode, data)
	}
	resp, data = e.do(http.MethodGet, "/api/models/acme/bert/revision/"+info.Sha, "", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("info by sha: %d %s", resp.StatusCode, data)
	}

	// Resolve: HEAD and GET carry the hub headers, ETag is the real digest.
	req, _ := http.NewRequest(http.MethodHead, e.srv.URL+"/acme/bert/resolve/main/model.bin", nil)
	head, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	head.Body.Close()
	if head.StatusCode != 200 || head.Header.Get("ETag") != `"`+oid+`"` || head.Header.Get("X-Repo-Commit") != info.Sha || head.Header.Get("Content-Length") != "4096" {
		t.Fatalf("HEAD headers: %d %v", head.StatusCode, head.Header)
	}
	resp, data = e.do(http.MethodGet, "/acme/bert/resolve/main/README.md", "", nil)
	if resp.StatusCode != 200 || string(data) != "# hi there" {
		t.Fatalf("GET resolve: %d %q", resp.StatusCode, data)
	}
	resp, data = e.do(http.MethodGet, "/api/models/acme/bert/resolve/"+info.Sha+"/README.md", "", nil)
	if resp.StatusCode != 200 || string(data) != "# hi there" {
		t.Fatalf("GET resolve by sha under /api: %d %q", resp.StatusCode, data)
	}
	resp, _ = e.do(http.MethodGet, "/acme/bert/resolve/main/../../../etc/passwd", "", nil)
	if resp.StatusCode == 200 {
		t.Fatalf("traversal served a file")
	}
	resp, data = e.do(http.MethodGet, "/acme/bert/resolve/main/nope.txt", "", nil)
	if resp.StatusCode != 404 {
		t.Fatalf("missing file: %d %s", resp.StatusCode, data)
	}

	// Range requests work for partial downloads.
	resp, data = e.do(http.MethodGet, "/acme/bert/resolve/main/model.bin", "", nil, "Range", "bytes=0-9")
	if resp.StatusCode != 206 || len(data) != 10 {
		t.Fatalf("range: %d len=%d", resp.StatusCode, len(data))
	}

	// Tree listing.
	resp, data = e.do(http.MethodGet, "/api/models/acme/bert/tree/main", "", nil)
	var tree []struct {
		Path string `json:"path"`
		Type string `json:"type"`
		Oid  string `json:"oid"`
	}
	decode(t, data, &tree)
	if resp.StatusCode != 200 || len(tree) != 2 || tree[1].Oid != oid {
		t.Fatalf("tree: %d %s", resp.StatusCode, data)
	}

	// Lists are bare arrays, as huggingface_hub expects.
	resp, data = e.do(http.MethodGet, "/api/models?search=bert", "", nil)
	var list []map[string]interface{}
	decode(t, data, &list)
	if resp.StatusCode != 200 || len(list) != 1 {
		t.Fatalf("list: %d %s", resp.StatusCode, data)
	}

	// Direct upload from the UI and delete.
	resp, data = e.do(http.MethodPost, "/api/upload/model/acme/bert/docs/guide.txt", tok, []byte("guide"))
	if resp.StatusCode != 201 {
		t.Fatalf("direct upload: %d %s", resp.StatusCode, data)
	}
	resp, _ = e.do(http.MethodDelete, "/api/models/acme/bert/files/docs/guide.txt", tok, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("delete file: %d", resp.StatusCode)
	}

	// Private repo is hidden from anonymous callers.
	resp, _ = e.do(http.MethodPut, "/api/models/acme/bert/settings", tok, map[string]bool{"private": true})
	if resp.StatusCode != 200 {
		t.Fatalf("settings: %d", resp.StatusCode)
	}
	resp, _ = e.do(http.MethodGet, "/acme/bert/resolve/main/README.md", "", nil)
	if resp.StatusCode != 401 {
		t.Fatalf("private resolve anonymous should be 401, got %d", resp.StatusCode)
	}
	resp, data = e.do(http.MethodGet, "/api/models", "", nil)
	decode(t, data, &list)
	if len(list) != 0 {
		t.Fatalf("private repo listed anonymously: %s", data)
	}

	// Delete via huggingface_hub style body.
	resp, _ = e.do(http.MethodDelete, "/api/repos/delete", tok, map[string]string{"name": "bert", "organization": "acme", "type": "model"})
	if resp.StatusCode != 204 {
		t.Fatalf("delete repo: %d", resp.StatusCode)
	}
	resp, _ = e.do(http.MethodGet, "/api/models/acme/bert", tok, nil)
	if resp.StatusCode != 404 {
		t.Fatalf("deleted repo should be 404, got %d", resp.StatusCode)
	}
}

func TestDatasetsAndSpacesRoutes(t *testing.T) {
	e := newEnv(t)
	tok := e.login("admin", "admin123")
	resp, data := e.do(http.MethodPost, "/api/repos/create", tok, map[string]interface{}{"name": "corpus", "organization": "acme", "type": "dataset"})
	if resp.StatusCode != 200 {
		t.Fatalf("create dataset: %d %s", resp.StatusCode, data)
	}
	resp, _ = e.do(http.MethodPost, "/api/upload/dataset/acme/corpus/train.csv", tok, []byte("a,b\n1,2\n"))
	if resp.StatusCode != 201 {
		t.Fatalf("upload: %d", resp.StatusCode)
	}
	resp, data = e.do(http.MethodGet, "/datasets/acme/corpus/resolve/main/train.csv", "", nil)
	if resp.StatusCode != 200 || string(data) != "a,b\n1,2\n" {
		t.Fatalf("dataset resolve: %d %q", resp.StatusCode, data)
	}
	resp, _ = e.do(http.MethodGet, "/api/datasets/acme/corpus", "", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("dataset info: %d", resp.StatusCode)
	}
	resp, _ = e.do(http.MethodGet, "/api/models/acme/corpus", "", nil)
	if resp.StatusCode != 404 {
		t.Fatalf("dataset must not appear as model: %d", resp.StatusCode)
	}
}

func TestAdminUsersGroupsSettings(t *testing.T) {
	e := newEnv(t)
	admin := e.login("admin", "admin123")

	resp, data := e.do(http.MethodPost, "/api/users", admin, map[string]interface{}{
		"username": "dev", "email": "dev@x", "password": "devpass123", "role": "user",
	})
	if resp.StatusCode != 201 {
		t.Fatalf("create user: %d %s", resp.StatusCode, data)
	}
	var created map[string]interface{}
	decode(t, data, &created)
	if created["role"] != "user" || created["status"] != "active" {
		t.Fatalf("unexpected user view %s", data)
	}
	dev := e.login("dev", "devpass123")

	// Non-admins cannot list users or create groups.
	resp, _ = e.do(http.MethodGet, "/api/users", dev, nil)
	if resp.StatusCode != 403 {
		t.Fatalf("dev listing users should be 403, got %d", resp.StatusCode)
	}
	resp, _ = e.do(http.MethodPost, "/api/groups", dev, map[string]string{"name": "x"})
	if resp.StatusCode != 403 {
		t.Fatalf("dev creating group should be 403, got %d", resp.StatusCode)
	}
	// But can create repositories (write scope) and not delete them.
	resp, _ = e.do(http.MethodPost, "/api/repos/create", dev, map[string]string{"name": "mine", "type": "model"})
	if resp.StatusCode != 200 {
		t.Fatalf("dev create repo: %d", resp.StatusCode)
	}
	resp, _ = e.do(http.MethodDelete, "/api/repos/model/dev/mine", dev, nil)
	if resp.StatusCode != 403 {
		t.Fatalf("dev delete repo should be 403, got %d", resp.StatusCode)
	}

	// Group grants delete.
	resp, data = e.do(http.MethodPost, "/api/groups", admin, map[string]interface{}{
		"name": "maintainers", "description": "can delete", "permissions": []string{"delete"}, "members": []string{"dev"},
	})
	if resp.StatusCode != 201 {
		t.Fatalf("create group: %d %s", resp.StatusCode, data)
	}
	resp, _ = e.do(http.MethodDelete, "/api/repos/model/dev/mine", dev, nil)
	if resp.StatusCode != 204 {
		t.Fatalf("dev delete repo with group should be 204, got %d", resp.StatusCode)
	}
	resp, data = e.do(http.MethodGet, "/api/groups", dev, nil)
	var groups struct {
		Items []struct {
			Name    string   `json:"name"`
			Members []string `json:"members"`
		} `json:"items"`
	}
	decode(t, data, &groups)
	if resp.StatusCode != 200 || len(groups.Items) != 1 || groups.Items[0].Members[0] != "dev" {
		t.Fatalf("groups: %d %s", resp.StatusCode, data)
	}

	// Disable user via status; login then fails.
	resp, _ = e.do(http.MethodPut, "/api/users/dev", admin, map[string]string{"status": "disabled"})
	if resp.StatusCode != 200 {
		t.Fatalf("disable: %d", resp.StatusCode)
	}
	resp, _ = e.do(http.MethodPost, "/api/login", "", map[string]string{"username": "dev", "password": "devpass123"})
	if resp.StatusCode != 403 {
		t.Fatalf("disabled login should be 403, got %d", resp.StatusCode)
	}
	resp, _ = e.do(http.MethodGet, "/api/whoami-v2", dev, nil)
	if resp.StatusCode != 403 {
		t.Fatalf("disabled token should be 403, got %d", resp.StatusCode)
	}
	resp, _ = e.do(http.MethodDelete, "/api/users/admin", admin, nil)
	if resp.StatusCode != 400 {
		t.Fatalf("self delete should be 400, got %d", resp.StatusCode)
	}
	resp, _ = e.do(http.MethodDelete, "/api/users/dev", admin, nil)
	if resp.StatusCode != 204 {
		t.Fatalf("delete user: %d", resp.StatusCode)
	}

	// Settings round trip through both the root and /api paths.
	resp, _ = e.do(http.MethodPut, "/api/settings", admin, map[string]interface{}{"instanceName": "My Registry"})
	if resp.StatusCode != 200 {
		t.Fatalf("put settings: %d", resp.StatusCode)
	}
	resp, data = e.do(http.MethodGet, "/api/settings/general", admin, nil)
	var general map[string]interface{}
	decode(t, data, &general)
	if resp.StatusCode != 200 || general["instanceName"] != "My Registry" || general["timezone"] != "UTC" {
		t.Fatalf("get settings: %d %s", resp.StatusCode, data)
	}
	resp, _ = e.do(http.MethodGet, "/api/settings/bogus", admin, nil)
	if resp.StatusCode != 404 {
		t.Fatalf("unknown section should be 404, got %d", resp.StatusCode)
	}

	// Audit log captured the activity; metrics summary is served.
	resp, data = e.do(http.MethodGet, "/v1/audit?action=user.create", admin, nil)
	var auditOut struct {
		Total int `json:"total"`
	}
	decode(t, data, &auditOut)
	if resp.StatusCode != 200 || auditOut.Total != 1 {
		t.Fatalf("audit: %d %s", resp.StatusCode, data)
	}
	resp, data = e.do(http.MethodGet, "/v1/metrics", admin, nil)
	if resp.StatusCode != 200 || !strings.Contains(string(data), `"repositories"`) {
		t.Fatalf("metrics json: %d %s", resp.StatusCode, data)
	}
}

func TestAPITokensOverHTTP(t *testing.T) {
	e := newEnv(t)
	admin := e.login("admin", "admin123")
	resp, data := e.do(http.MethodPost, "/api/token", admin, map[string]interface{}{"name": "ci", "scopes": []string{"read", "write"}})
	if resp.StatusCode != 201 {
		t.Fatalf("create token: %d %s", resp.StatusCode, data)
	}
	var tok struct {
		Token string `json:"token"`
		ID    string `json:"id"`
	}
	decode(t, data, &tok)
	resp, _ = e.do(http.MethodPost, "/api/repos/create", tok.Token, map[string]string{"name": "via-token", "type": "model"})
	if resp.StatusCode != 200 {
		t.Fatalf("create with api token: %d", resp.StatusCode)
	}
	resp, _ = e.do(http.MethodGet, "/api/users", tok.Token, nil)
	if resp.StatusCode != 403 {
		t.Fatalf("read/write token must not be admin, got %d", resp.StatusCode)
	}
	resp, _ = e.do(http.MethodDelete, "/api/tokens/"+tok.ID, admin, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("revoke: %d", resp.StatusCode)
	}
	resp, _ = e.do(http.MethodGet, "/api/whoami-v2", tok.Token, nil)
	if resp.StatusCode != 401 {
		t.Fatalf("revoked token should be 401, got %d", resp.StatusCode)
	}
}

func TestCORSPreflight(t *testing.T) {
	e := newEnv(t)
	req, _ := http.NewRequest(http.MethodOptions, e.srv.URL+"/api/models", nil)
	req.Header.Set("Origin", "http://localhost:3000")
	req.Header.Set("Access-Control-Request-Method", "POST")
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 204 || resp.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("preflight: %d %v", resp.StatusCode, resp.Header)
	}
}

func TestRepositoryGroupRestrictions(t *testing.T) {
	e := newEnv(t)
	admin := e.login("admin", "admin123")

	for _, u := range []string{"member", "outsider"} {
		resp, data := e.do(http.MethodPost, "/api/users", admin, map[string]interface{}{"username": u, "email": u + "@x", "password": u + "pass123", "role": "user"})
		if resp.StatusCode != 201 {
			t.Fatalf("create %s: %d %s", u, resp.StatusCode, data)
		}
	}
	resp, _ := e.do(http.MethodPost, "/api/groups", admin, map[string]interface{}{"name": "team", "permissions": []string{"delete"}, "members": []string{"member"}})
	if resp.StatusCode != 201 {
		t.Fatalf("create group: %d", resp.StatusCode)
	}
	member := e.login("member", "memberpass123")
	outsider := e.login("outsider", "outsiderpass123")

	resp, _ = e.do(http.MethodPost, "/api/repos/create", admin, map[string]interface{}{"name": "secret", "organization": "acme", "type": "model", "private": true})
	if resp.StatusCode != 200 {
		t.Fatalf("create repo: %d", resp.StatusCode)
	}
	resp, _ = e.do(http.MethodPost, "/api/upload/model/acme/secret/README.md", admin, []byte("hi"))
	if resp.StatusCode != 201 {
		t.Fatalf("seed upload: %d", resp.StatusCode)
	}

	// Before restriction: any reader sees the private repo.
	resp, _ = e.do(http.MethodGet, "/api/models/acme/secret", outsider, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("unrestricted private read by outsider: %d", resp.StatusCode)
	}

	// Only admins may set groups; unknown groups are rejected.
	resp, _ = e.do(http.MethodPut, "/api/repositories/acme/secret/groups", member, map[string]interface{}{"groups": []string{"team"}})
	if resp.StatusCode != 403 {
		t.Fatalf("non-admin set groups should be 403, got %d", resp.StatusCode)
	}
	resp, data := e.do(http.MethodPut, "/api/repositories/acme/secret/groups", admin, map[string]interface{}{"groups": []string{"nope"}})
	if resp.StatusCode != 400 {
		t.Fatalf("unknown group should be 400, got %d %s", resp.StatusCode, data)
	}
	resp, data = e.do(http.MethodPut, "/api/repositories/acme/secret/groups", admin, map[string]interface{}{"groups": []string{"team"}})
	if resp.StatusCode != 200 || !strings.Contains(string(data), `"groups":["team"]`) {
		t.Fatalf("set groups: %d %s", resp.StatusCode, data)
	}

	// Outsider is locked out of reads, writes and deletes; member and admin are not.
	for _, c := range []struct {
		method, path, tok string
		body              interface{}
		want              int
	}{
		{http.MethodGet, "/api/models/acme/secret", outsider, nil, 403},
		{http.MethodGet, "/acme/secret/resolve/main/README.md", outsider, nil, 403},
		{http.MethodPost, "/api/upload/model/acme/secret/x.txt", outsider, []byte("x"), 403},
		{http.MethodPost, "/api/models/acme/secret/preupload/main", outsider, map[string]interface{}{"files": []interface{}{}}, 403},
		{http.MethodDelete, "/api/repos/model/acme/secret", outsider, nil, 403},
		{http.MethodGet, "/api/models/acme/secret", member, nil, 200},
		{http.MethodGet, "/acme/secret/resolve/main/README.md", member, nil, 200},
		{http.MethodPost, "/api/upload/model/acme/secret/y.txt", member, []byte("y"), 201},
		{http.MethodGet, "/api/models/acme/secret", admin, nil, 200},
	} {
		resp, data := e.do(c.method, c.path, c.tok, c.body)
		if resp.StatusCode != c.want {
			t.Errorf("%s %s as %s: got %d want %d (%s)", c.method, c.path, c.tok[:6], resp.StatusCode, c.want, data)
		}
	}

	// Restricted repos are hidden from listings for non-members.
	resp, data = e.do(http.MethodGet, "/api/models", outsider, nil)
	if resp.StatusCode != 200 || strings.Contains(string(data), "acme/secret") {
		t.Fatalf("restricted repo listed to outsider: %s", data)
	}
	resp, data = e.do(http.MethodGet, "/api/repositories", outsider, nil)
	if strings.Contains(string(data), "acme/secret") {
		t.Fatalf("restricted repo listed in admin API to outsider: %s", data)
	}

	// Clearing the list restores access.
	resp, _ = e.do(http.MethodPut, "/api/repositories/acme/secret/groups", admin, map[string]interface{}{"groups": []string{}})
	if resp.StatusCode != 200 {
		t.Fatalf("clear groups: %d", resp.StatusCode)
	}
	resp, _ = e.do(http.MethodGet, "/api/models/acme/secret", outsider, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("after clearing groups outsider should read: %d", resp.StatusCode)
	}

	// API tokens keep group membership but stay capped by their scopes.
	resp, data = e.do(http.MethodPut, "/api/repositories/acme/secret/groups", admin, map[string]interface{}{"groups": []string{"team"}})
	resp, data = e.do(http.MethodPost, "/api/token", member, map[string]interface{}{"name": "ro", "scopes": []string{"read"}})
	var tok struct {
		Token string `json:"token"`
	}
	decode(t, data, &tok)
	resp, _ = e.do(http.MethodGet, "/acme/secret/resolve/main/README.md", tok.Token, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("member read-only token should read restricted repo: %d", resp.StatusCode)
	}
	resp, _ = e.do(http.MethodDelete, "/api/models/acme/secret/files/README.md", tok.Token, nil)
	if resp.StatusCode != 403 {
		t.Fatalf("read-only token must not delete even though the group grants delete: %d", resp.StatusCode)
	}
}

// fakeHub mimics the parts of the HuggingFace Hub API a pull-through needs.
func fakeHub(t *testing.T, sha string, files map[string]string) (*httptest.Server, *int64) {
	t.Helper()
	var gets int64
	mux := http.NewServeMux()
	mux.HandleFunc("/api/models/up/tiny", func(w http.ResponseWriter, r *http.Request) {
		sibs := []map[string]interface{}{}
		for name, content := range files {
			s := map[string]interface{}{"rfilename": name, "size": len(content)}
			if strings.HasSuffix(name, ".bin") {
				sum := sha256.Sum256([]byte(content))
				s["lfs"] = map[string]interface{}{"oid": hex.EncodeToString(sum[:]), "size": len(content)}
			}
			sibs = append(sibs, s)
		}
		json.NewEncoder(w).Encode(map[string]interface{}{"id": "up/tiny", "sha": sha, "siblings": sibs, "lastModified": "2026-01-02T03:04:05.000Z"})
	})
	mux.HandleFunc("/up/tiny/resolve/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/up/tiny/resolve/")
		parts := strings.SplitN(rest, "/", 2)
		if len(parts) != 2 || parts[0] != sha {
			http.NotFound(w, r)
			return
		}
		content, ok := files[parts[1]]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("ETag", `"etag-`+parts[1]+`"`)
		w.Header().Set("X-Repo-Commit", sha)
		if r.Method == http.MethodGet {
			atomic.AddInt64(&gets, 1)
		}
		// ServeContent honours HEAD and Range like the real hub's CDN.
		http.ServeContent(w, r, parts[1], time.Time{}, strings.NewReader(content))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &gets
}

func TestPullThroughRemote(t *testing.T) {
	e := newEnv(t)
	admin := e.login("admin", "admin123")
	sha := strings.Repeat("ab", 20)
	hub, gets := fakeHub(t, sha, map[string]string{"config.json": `{"hidden": 1}`, "model.bin": strings.Repeat("w", 5000)})

	// Only admins manage remotes; names and URLs are validated.
	resp, data := e.do(http.MethodPost, "/api/users", admin, map[string]interface{}{"username": "dev", "email": "d@x", "password": "devpass123", "role": "user"})
	if resp.StatusCode != 201 {
		t.Fatalf("create dev: %d %s", resp.StatusCode, data)
	}
	dev := e.login("dev", "devpass123")
	resp, _ = e.do(http.MethodPost, "/api/remotes", dev, map[string]interface{}{"name": "hub", "url": hub.URL})
	if resp.StatusCode != 403 {
		t.Fatalf("non-admin create remote should be 403, got %d", resp.StatusCode)
	}
	resp, _ = e.do(http.MethodPost, "/api/remotes", admin, map[string]interface{}{"name": "Bad Name", "url": hub.URL})
	if resp.StatusCode != 400 {
		t.Fatalf("bad remote name should be 400, got %d", resp.StatusCode)
	}
	resp, data = e.do(http.MethodPost, "/api/remotes", admin, map[string]interface{}{"name": "hub", "url": hub.URL, "token": "secret-token", "metadataTTL": 1})
	if resp.StatusCode != 201 || strings.Contains(string(data), "secret-token") || !strings.Contains(string(data), `"tokenSet":true`) {
		t.Fatalf("create remote: %d %s", resp.StatusCode, data)
	}

	// Transparent lookup: unknown locally, found upstream, served with upstream sha.
	resp, data = e.do(http.MethodGet, "/api/models/up/tiny", "", nil)
	var info struct {
		Sha      string `json:"sha"`
		Source   string `json:"source"`
		Siblings []struct {
			Rfilename string `json:"rfilename"`
		} `json:"siblings"`
	}
	decode(t, data, &info)
	if resp.StatusCode != 200 || info.Sha != sha || info.Source != "hub" || len(info.Siblings) != 2 {
		t.Fatalf("info via remote: %d %s", resp.StatusCode, data)
	}
	resp, _ = e.do(http.MethodGet, "/api/models/up/missing", "", nil)
	if resp.StatusCode != 404 {
		t.Fatalf("missing upstream repo should be 404, got %d", resp.StatusCode)
	}

	// HEAD relays validators without downloading; GET streams and caches.
	req, _ := http.NewRequest(http.MethodHead, e.srv.URL+"/up/tiny/resolve/main/config.json", nil)
	head, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	head.Body.Close()
	if head.StatusCode != 200 || head.Header.Get("ETag") != `"etag-config.json"` || head.Header.Get("X-Repo-Commit") != sha || head.Header.Get("Content-Length") != "13" || head.Header.Get("X-Cache") != "MISS" {
		t.Fatalf("HEAD via remote: %d %v", head.StatusCode, head.Header)
	}
	if atomic.LoadInt64(gets) != 0 {
		t.Fatalf("HEAD must not download, upstream GETs=%d", *gets)
	}
	resp, data = e.do(http.MethodGet, "/up/tiny/resolve/main/config.json", "", nil)
	if resp.StatusCode != 200 || string(data) != `{"hidden": 1}` || resp.Header.Get("X-Cache") != "MISS" {
		t.Fatalf("GET via remote: %d %q %v", resp.StatusCode, data, resp.Header)
	}
	resp, data = e.do(http.MethodGet, "/up/tiny/resolve/"+sha+"/config.json", "", nil)
	if resp.StatusCode != 200 || string(data) != `{"hidden": 1}` || resp.Header.Get("X-Cache") != "HIT" || resp.Header.Get("ETag") != `"etag-config.json"` {
		t.Fatalf("second GET should be a cache hit with the same ETag: %d %v", resp.StatusCode, resp.Header)
	}
	if atomic.LoadInt64(gets) != 1 {
		t.Fatalf("expected exactly one upstream GET, got %d", *gets)
	}

	// Tree reports per-file cache state; LFS info comes from upstream.
	resp, data = e.do(http.MethodGet, "/api/models/up/tiny/tree/main", "", nil)
	var tree []struct {
		Path   string `json:"path"`
		Cached bool   `json:"cached"`
		LFS    *struct {
			Oid string `json:"oid"`
		} `json:"lfs"`
	}
	decode(t, data, &tree)
	if resp.StatusCode != 200 || len(tree) != 2 {
		t.Fatalf("tree: %d %s", resp.StatusCode, data)
	}
	for _, entry := range tree {
		if entry.Path == "config.json" && !entry.Cached {
			t.Fatalf("config.json should be cached: %s", data)
		}
		if entry.Path == "model.bin" && (entry.Cached || entry.LFS == nil) {
			t.Fatalf("model.bin should be uncached LFS: %s", data)
		}
	}

	// Range requests on uncached files are proxied, not cached.
	resp, data = e.do(http.MethodGet, "/up/tiny/resolve/main/model.bin", "", nil, "Range", "bytes=0-9")
	if resp.StatusCode != 206 || len(data) != 10 {
		t.Fatalf("range via remote: %d len=%d", resp.StatusCode, len(data))
	}

	// Listings include the cached repository with its source.
	resp, data = e.do(http.MethodGet, "/api/models", "", nil)
	if !strings.Contains(string(data), `"up/tiny"`) || !strings.Contains(string(data), `"source":"hub"`) {
		t.Fatalf("cached repo missing from list: %s", data)
	}
	resp, data = e.do(http.MethodGet, "/api/repositories", admin, nil)
	if !strings.Contains(string(data), `"source":"hub"`) {
		t.Fatalf("cached repo missing from admin list: %s", data)
	}

	// Pinned endpoint: /remotes/{name} works, unknown remote does not.
	resp, _ = e.do(http.MethodGet, "/remotes/hub/api/models/up/tiny", "", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("pinned remote info: %d", resp.StatusCode)
	}
	resp, data = e.do(http.MethodGet, "/remotes/hub/up/tiny/resolve/main/config.json", "", nil)
	if resp.StatusCode != 200 || string(data) != `{"hidden": 1}` {
		t.Fatalf("pinned remote resolve: %d %s", resp.StatusCode, data)
	}
	resp, _ = e.do(http.MethodGet, "/remotes/nope/api/models/up/tiny", "", nil)
	if resp.StatusCode != 404 {
		t.Fatalf("unknown remote should be 404, got %d", resp.StatusCode)
	}

	// Writes to cached repositories are refused.
	resp, _ = e.do(http.MethodPost, "/api/models/up/tiny/preupload/main", admin, map[string]interface{}{"files": []interface{}{}})
	if resp.StatusCode != 404 {
		t.Fatalf("preupload to cached repo should be 404, got %d", resp.StatusCode)
	}

	// Stale metadata is served when the upstream is unreachable.
	time.Sleep(1100 * time.Millisecond)
	hub.Close()
	resp, data = e.do(http.MethodGet, "/api/models/up/tiny", "", nil)
	if resp.StatusCode != 200 || !strings.Contains(string(data), sha) {
		t.Fatalf("stale metadata not served while upstream down: %d %s", resp.StatusCode, data)
	}
	resp, data = e.do(http.MethodGet, "/up/tiny/resolve/main/config.json", "", nil)
	if resp.StatusCode != 200 || resp.Header.Get("X-Cache") != "HIT" {
		t.Fatalf("cached file should still serve while upstream down: %d", resp.StatusCode)
	}
	resp, _ = e.do(http.MethodGet, "/up/tiny/resolve/main/model.bin", "", nil)
	if resp.StatusCode != 502 {
		t.Fatalf("uncached file with upstream down should be 502, got %d", resp.StatusCode)
	}

	// Stats, purge, delete.
	resp, data = e.do(http.MethodGet, "/api/remotes", admin, nil)
	if resp.StatusCode != 200 || !strings.Contains(string(data), `"repositories":1`) {
		t.Fatalf("remote stats: %d %s", resp.StatusCode, data)
	}
	resp, _ = e.do(http.MethodDelete, "/api/remotes/hub/cache", admin, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("purge: %d", resp.StatusCode)
	}
	resp, data = e.do(http.MethodGet, "/api/models", "", nil)
	if strings.Contains(string(data), `"up/tiny"`) {
		t.Fatalf("purged repo still listed: %s", data)
	}
	resp, _ = e.do(http.MethodDelete, "/api/remotes/hub", admin, nil)
	if resp.StatusCode != 204 {
		t.Fatalf("delete remote: %d", resp.StatusCode)
	}
	resp, _ = e.do(http.MethodGet, "/api/models/up/tiny", "", nil)
	if resp.StatusCode != 404 {
		t.Fatalf("after removing the remote lookups should 404, got %d", resp.StatusCode)
	}
}

func TestBranding(t *testing.T) {
	e := newEnv(t)
	admin := e.login("admin", "admin123")

	resp, data := e.do(http.MethodGet, "/api/branding", "", nil)
	if resp.StatusCode != 200 || !strings.Contains(string(data), `"instanceName":"Ladon"`) || !strings.Contains(string(data), `"logoUrl":null`) {
		t.Fatalf("default branding: %d %s", resp.StatusCode, data)
	}

	// Only admins change it; colours are validated.
	resp, _ = e.do(http.MethodPut, "/api/settings/general", "", map[string]interface{}{"instanceName": "Nope"})
	if resp.StatusCode != 401 {
		t.Fatalf("anonymous branding change should be 401, got %d", resp.StatusCode)
	}
	resp, _ = e.do(http.MethodPut, "/api/settings/general", admin, map[string]interface{}{"accentColor": "red"})
	if resp.StatusCode != 400 {
		t.Fatalf("bad colour should be 400, got %d", resp.StatusCode)
	}
	resp, _ = e.do(http.MethodPut, "/api/settings/general", admin, map[string]interface{}{"instanceName": "Acme Models", "tagline": "Internal model hub", "accentColor": "#7c3aed"})
	if resp.StatusCode != 200 {
		t.Fatalf("set branding: %d", resp.StatusCode)
	}
	resp, data = e.do(http.MethodGet, "/api/branding", "", nil)
	if !strings.Contains(string(data), `"instanceName":"Acme Models"`) || !strings.Contains(string(data), `"accentColor":"#7c3aed"`) || !strings.Contains(string(data), `"tagline":"Internal model hub"`) {
		t.Fatalf("branding after update: %s", data)
	}

	// Logo upload: svg accepted, scripts rejected, served publicly, removable.
	// Themes: validated, public, and backdrop images are admin only.
	resp, _ = e.do(http.MethodPut, "/api/settings/general", admin, map[string]interface{}{"theme": "neon"})
	if resp.StatusCode != 400 {
		t.Fatalf("unknown theme should be 400, got %d", resp.StatusCode)
	}
	resp, _ = e.do(http.MethodPut, "/api/settings/general", admin, map[string]interface{}{"theme": "grid"})
	if resp.StatusCode != 200 {
		t.Fatalf("set theme: %d", resp.StatusCode)
	}
	if resp, _ := e.do(http.MethodPut, "/api/settings/general", admin, map[string]interface{}{"backdrop": "photo"}); resp.StatusCode != 400 {
		t.Fatalf("bad backdrop mode should be 400, got %d", resp.StatusCode)
	}
	resp, data = e.do(http.MethodGet, "/api/branding", "", nil)
	if !strings.Contains(string(data), `"backdrop":"theme"`) {
		t.Fatalf("default backdrop mode: %s", data)
	}
	e.do(http.MethodPut, "/api/settings/general", admin, map[string]interface{}{"backdrop": "none"})
	resp, data = e.do(http.MethodGet, "/api/branding", "", nil)
	if !strings.Contains(string(data), `"theme":"grid"`) || !strings.Contains(string(data), `"themes":["default","junkyard","grid"]`) || !strings.Contains(string(data), `"backdropUrl":null`) || !strings.Contains(string(data), `"backdrop":"none"`) {
		t.Fatalf("branding theme: %s", data)
	}
	png := []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89")
	if resp, _ := e.do(http.MethodPut, "/api/branding/backdrop", "", png, "Content-Type", "image/png"); resp.StatusCode != 401 {
		t.Fatalf("anonymous backdrop upload should be 401, got %d", resp.StatusCode)
	}
	if resp, _ := e.do(http.MethodPut, "/api/branding/backdrop", admin, []byte("not an image"), "Content-Type", "image/png"); resp.StatusCode != 400 {
		t.Fatalf("mismatched backdrop content should be 400, got %d", resp.StatusCode)
	}
	resp, data = e.do(http.MethodPut, "/api/branding/backdrop", admin, png, "Content-Type", "image/png")
	if resp.StatusCode != 200 || !strings.Contains(string(data), `"backdropUrl":"/api/branding/backdrop?v=`) {
		t.Fatalf("backdrop upload: %d %s", resp.StatusCode, data)
	}
	resp, data = e.do(http.MethodGet, "/api/branding/backdrop", "", nil)
	if resp.StatusCode != 200 || !bytes.Equal(data, png) {
		t.Fatalf("backdrop download: %d", resp.StatusCode)
	}
	resp, data = e.do(http.MethodDelete, "/api/branding/backdrop", admin, nil)
	if resp.StatusCode != 200 || !strings.Contains(string(data), `"backdropUrl":null`) {
		t.Fatalf("backdrop delete: %d %s", resp.StatusCode, data)
	}
	resp, _ = e.do(http.MethodPut, "/api/branding/logo", "", []byte("<svg xmlns='http://www.w3.org/2000/svg'/>"), "Content-Type", "image/svg+xml")
	if resp.StatusCode != 401 {
		t.Fatalf("anonymous logo upload should be 401, got %d", resp.StatusCode)
	}
	resp, _ = e.do(http.MethodPut, "/api/branding/logo", admin, []byte("<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>"), "Content-Type", "image/svg+xml")
	if resp.StatusCode != 400 {
		t.Fatalf("svg with script should be 400, got %d", resp.StatusCode)
	}
	resp, _ = e.do(http.MethodPut, "/api/branding/logo", admin, []byte("not an image"), "Content-Type", "image/png")
	if resp.StatusCode != 400 {
		t.Fatalf("invalid png should be 400, got %d", resp.StatusCode)
	}
	resp, data = e.do(http.MethodPut, "/api/branding/logo", admin, []byte("<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 10 10'><circle r='5'/></svg>"), "Content-Type", "image/svg+xml")
	if resp.StatusCode != 200 || !strings.Contains(string(data), `"logoUrl":"/api/branding/logo?v=`) {
		t.Fatalf("upload svg: %d %s", resp.StatusCode, data)
	}
	resp, data = e.do(http.MethodGet, "/api/branding/logo", "", nil)
	if resp.StatusCode != 200 || !strings.Contains(string(data), "<circle") || !strings.Contains(resp.Header.Get("Content-Type"), "svg") {
		t.Fatalf("serve logo: %d %s %s", resp.StatusCode, resp.Header.Get("Content-Type"), data)
	}
	resp, data = e.do(http.MethodDelete, "/api/branding/logo", admin, nil)
	if resp.StatusCode != 200 || !strings.Contains(string(data), `"logoUrl":null`) {
		t.Fatalf("delete logo: %d %s", resp.StatusCode, data)
	}
	resp, _ = e.do(http.MethodGet, "/api/branding/logo", "", nil)
	if resp.StatusCode != 404 {
		t.Fatalf("logo after delete should be 404, got %d", resp.StatusCode)
	}
}

// buildDeb assembles a minimal valid .deb (ar archive with control.tar.gz).
func buildDeb(t *testing.T, name, version, arch string) []byte {
	t.Helper()
	tarGz := func(files map[string]string) []byte {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		for n, c := range files {
			tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(c))})
			tw.Write([]byte(c))
		}
		tw.Close()
		gz.Close()
		return buf.Bytes()
	}
	control := fmt.Sprintf("Package: %s\nVersion: %s\nArchitecture: %s\nMaintainer: Test <t@x>\nDescription: test package\n a longer description\n", name, version, arch)
	members := []struct {
		name string
		data []byte
	}{
		{"debian-binary", []byte("2.0\n")},
		{"control.tar.gz", tarGz(map[string]string{"./control": control})},
		{"data.tar.gz", tarGz(map[string]string{"./usr/share/doc/" + name + "/README": "hi\n"})},
	}
	var ar bytes.Buffer
	ar.WriteString("!<arch>\n")
	for _, m := range members {
		fmt.Fprintf(&ar, "%-16s%-12d%-6d%-6d%-8s%-10d`\n", m.name, 0, 0, 0, "100644", len(m.data))
		ar.Write(m.data)
		if len(m.data)%2 == 1 {
			ar.WriteByte('\n')
		}
	}
	return ar.Bytes()
}

func TestAPTHostedRepository(t *testing.T) {
	e := newEnv(t)
	admin := e.login("admin", "admin123")
	resp, data := e.do(http.MethodPost, "/api/users", admin, map[string]interface{}{"username": "dev", "email": "d@x", "password": "devpass123", "role": "user"})
	if resp.StatusCode != 201 {
		t.Fatalf("create dev: %d %s", resp.StatusCode, data)
	}
	dev := e.login("dev", "devpass123")

	resp, _ = e.do(http.MethodPost, "/api/apt/repos", dev, map[string]interface{}{"name": "internal"})
	if resp.StatusCode != 403 {
		t.Fatalf("non-admin create apt repo should be 403, got %d", resp.StatusCode)
	}
	resp, data = e.do(http.MethodPost, "/api/apt/repos", admin, map[string]interface{}{"name": "internal", "description": "Internal tools"})
	if resp.StatusCode != 201 {
		t.Fatalf("create apt repo: %d %s", resp.StatusCode, data)
	}
	resp, _ = e.do(http.MethodPost, "/api/apt/repos", admin, map[string]interface{}{"name": "internal"})
	if resp.StatusCode != 409 {
		t.Fatalf("duplicate apt repo should be 409, got %d", resp.StatusCode)
	}
	// A remote may not shadow a hosted repository.
	resp, _ = e.do(http.MethodPost, "/api/remotes", admin, map[string]interface{}{"name": "internal", "type": "apt", "url": "http://archive.ubuntu.com/ubuntu"})
	if resp.StatusCode != 409 {
		t.Fatalf("remote shadowing hosted repo should be 409, got %d", resp.StatusCode)
	}

	deb := buildDeb(t, "hello", "1.0-1", "amd64")
	resp, _ = e.do(http.MethodPut, "/apt/internal/upload/hello.deb?distribution=jammy", "", deb)
	if resp.StatusCode != 401 {
		t.Fatalf("anonymous upload should be 401, got %d", resp.StatusCode)
	}
	resp, _ = e.do(http.MethodPut, "/apt/internal/upload/hello.deb?distribution=jammy", dev, []byte("junk"))
	if resp.StatusCode != 400 {
		t.Fatalf("junk upload should be 400, got %d", resp.StatusCode)
	}
	resp, data = e.do(http.MethodPut, "/apt/internal/upload/hello.deb?distribution=jammy&component=main", dev, deb)
	if resp.StatusCode != 201 || !strings.Contains(string(data), `"filename":"pool/main/h/hello/hello_1.0-1_amd64.deb"`) {
		t.Fatalf("upload: %d %s", resp.StatusCode, data)
	}
	all := buildDeb(t, "tool", "2.0", "all")
	resp, _ = e.do(http.MethodPost, "/api/apt/repos/internal/packages?distribution=jammy&component=main", dev, all)
	if resp.StatusCode != 201 {
		t.Fatalf("upload arch all: %d", resp.StatusCode)
	}

	// Indexes exist, are signed, and verify with the published key.
	resp, data = e.do(http.MethodGet, "/apt/internal/dists/jammy/InRelease", "", nil)
	if resp.StatusCode != 200 || !strings.Contains(string(data), "BEGIN PGP SIGNED MESSAGE") || !strings.Contains(string(data), "Architectures: amd64") {
		t.Fatalf("InRelease: %d %s", resp.StatusCode, data)
	}
	_, keyData := e.do(http.MethodGet, "/apt/public.key", "", nil)
	keyring, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(keyData))
	if err != nil {
		t.Fatalf("read key: %v", err)
	}
	block, _ := clearsign.Decode(data)
	if block == nil {
		t.Fatal("InRelease is not a clearsigned block")
	}
	if _, err := openpgp.CheckDetachedSignature(keyring, bytes.NewReader(block.Bytes), block.ArmoredSignature.Body); err != nil {
		t.Fatalf("InRelease signature invalid: %v", err)
	}
	_, release := e.do(http.MethodGet, "/apt/internal/dists/jammy/Release", "", nil)
	_, sig := e.do(http.MethodGet, "/apt/internal/dists/jammy/Release.gpg", "", nil)
	if _, err := openpgp.CheckArmoredDetachedSignature(keyring, bytes.NewReader(release), bytes.NewReader(sig)); err != nil {
		t.Fatalf("Release.gpg invalid: %v", err)
	}
	resp, data = e.do(http.MethodGet, "/apt/internal/dists/jammy/main/binary-amd64/Packages", "", nil)
	if resp.StatusCode != 200 || !strings.Contains(string(data), "Package: hello") || !strings.Contains(string(data), "Package: tool") || !strings.Contains(string(data), "Filename: pool/main/h/hello/hello_1.0-1_amd64.deb") || !strings.Contains(string(data), "SHA256: ") {
		t.Fatalf("Packages: %d %s", resp.StatusCode, data)
	}
	if !strings.Contains(string(release), "main/binary-amd64/Packages.gz") {
		t.Fatalf("Release lacks hashes: %s", release)
	}
	resp, data = e.do(http.MethodGet, "/apt/internal/pool/main/h/hello/hello_1.0-1_amd64.deb", "", nil)
	if resp.StatusCode != 200 || !bytes.Equal(data, deb) {
		t.Fatalf("pool download: %d len=%d", resp.StatusCode, len(data))
	}
	resp, _ = e.do(http.MethodGet, "/apt/internal/../../etc/passwd", "", nil)
	if resp.StatusCode == 200 {
		t.Fatalf("traversal served a file")
	}
	resp, _ = e.do(http.MethodGet, "/apt/internal/repo.json", "", nil)
	if resp.StatusCode != 400 {
		t.Fatalf("repo.json must not be served, got %d", resp.StatusCode)
	}

	// Private repositories require a user; listing hides them from anonymous.
	resp, _ = e.do(http.MethodPut, "/api/apt/repos/internal", admin, map[string]interface{}{"private": true})
	if resp.StatusCode != 200 {
		t.Fatalf("set private: %d", resp.StatusCode)
	}
	resp, _ = e.do(http.MethodGet, "/apt/internal/dists/jammy/InRelease", "", nil)
	if resp.StatusCode != 401 {
		t.Fatalf("private anonymous should be 401, got %d", resp.StatusCode)
	}
	resp, _ = e.do(http.MethodGet, "/apt/internal/dists/jammy/InRelease", dev, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("private with user: %d", resp.StatusCode)
	}
	resp, data = e.do(http.MethodGet, "/api/apt/repos", "", nil)
	if strings.Contains(string(data), `"name":"internal"`) {
		t.Fatalf("private repo listed anonymously: %s", data)
	}

	// Remove a package; the index drops it and the pool file goes away.
	resp, _ = e.do(http.MethodDelete, "/api/apt/repos/internal/packages/jammy/main/amd64/hello/1.0-1", dev, nil)
	if resp.StatusCode != 403 {
		t.Fatalf("dev without delete scope should be 403, got %d", resp.StatusCode)
	}
	resp, _ = e.do(http.MethodDelete, "/api/apt/repos/internal/packages/jammy/main/amd64/hello/1.0-1", admin, nil)
	if resp.StatusCode != 204 {
		t.Fatalf("remove package: %d", resp.StatusCode)
	}
	resp, data = e.do(http.MethodGet, "/apt/internal/dists/jammy/main/binary-amd64/Packages", admin, nil)
	if strings.Contains(string(data), "Package: hello") || !strings.Contains(string(data), "Package: tool") {
		t.Fatalf("Packages after removal: %s", data)
	}
	resp, _ = e.do(http.MethodGet, "/apt/internal/pool/main/h/hello/hello_1.0-1_amd64.deb", admin, nil)
	if resp.StatusCode != 404 {
		t.Fatalf("removed pool file should be 404, got %d", resp.StatusCode)
	}
	resp, _ = e.do(http.MethodDelete, "/api/apt/repos/internal", admin, nil)
	if resp.StatusCode != 204 {
		t.Fatalf("delete repo: %d", resp.StatusCode)
	}
}

func TestAPTRemoteProxy(t *testing.T) {
	e := newEnv(t)
	admin := e.login("admin", "admin123")
	var hits int64
	inRelease := "Origin: Ubuntu\nSuite: jammy\n"
	mux := http.NewServeMux()
	mux.HandleFunc("/ubuntu/dists/jammy/InRelease", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.Header().Set("ETag", `"v1"`)
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Write([]byte(inRelease))
	})
	mux.HandleFunc("/ubuntu/pool/main/h/hello/hello_1.0_amd64.deb", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.Header().Set("Content-Type", "application/vnd.debian.binary-package")
		w.Write(bytes.Repeat([]byte("d"), 3000))
	})
	up := httptest.NewServer(mux)
	defer up.Close()

	resp, data := e.do(http.MethodPost, "/api/remotes", admin, map[string]interface{}{"name": "ubuntu", "type": "apt", "url": up.URL + "/ubuntu", "metadataTTL": 1})
	if resp.StatusCode != 201 || !strings.Contains(string(data), `"type":"apt"`) {
		t.Fatalf("create apt remote: %d %s", resp.StatusCode, data)
	}
	resp, _ = e.do(http.MethodPost, "/api/apt/repos", admin, map[string]interface{}{"name": "ubuntu"})
	if resp.StatusCode != 409 {
		t.Fatalf("hosted repo shadowing a remote should be 409, got %d", resp.StatusCode)
	}

	resp, data = e.do(http.MethodGet, "/apt/ubuntu/dists/jammy/InRelease", "", nil)
	if resp.StatusCode != 200 || string(data) != inRelease || resp.Header.Get("X-Cache") != "MISS" {
		t.Fatalf("proxy InRelease: %d %q %s", resp.StatusCode, data, resp.Header.Get("X-Cache"))
	}
	resp, data = e.do(http.MethodGet, "/apt/ubuntu/dists/jammy/InRelease", "", nil)
	if resp.StatusCode != 200 || resp.Header.Get("X-Cache") != "HIT" {
		t.Fatalf("second InRelease should be HIT: %d %s", resp.StatusCode, resp.Header.Get("X-Cache"))
	}
	resp, data = e.do(http.MethodGet, "/apt/ubuntu/pool/main/h/hello/hello_1.0_amd64.deb", "", nil)
	if resp.StatusCode != 200 || len(data) != 3000 {
		t.Fatalf("proxy deb: %d len=%d", resp.StatusCode, len(data))
	}
	resp, _ = e.do(http.MethodGet, "/apt/ubuntu/pool/main/h/hello/hello_1.0_amd64.deb", "", nil)
	if resp.Header.Get("X-Cache") != "HIT" {
		t.Fatalf("pool file should be cached forever")
	}
	if atomic.LoadInt64(&hits) != 2 {
		t.Fatalf("expected 2 upstream hits, got %d", hits)
	}
	// After the TTL the index is revalidated with a conditional request.
	time.Sleep(1100 * time.Millisecond)
	resp, _ = e.do(http.MethodGet, "/apt/ubuntu/dists/jammy/InRelease", "", nil)
	if resp.StatusCode != 200 || resp.Header.Get("X-Cache") != "REVALIDATED" {
		t.Fatalf("expected REVALIDATED, got %d %s", resp.StatusCode, resp.Header.Get("X-Cache"))
	}
	resp, _ = e.do(http.MethodGet, "/apt/ubuntu/dists/jammy/Missing", "", nil)
	if resp.StatusCode != 404 {
		t.Fatalf("missing upstream file should be 404, got %d", resp.StatusCode)
	}
	resp, data = e.do(http.MethodGet, "/api/apt/repos", admin, nil)
	if !strings.Contains(string(data), `"name":"ubuntu"`) || !strings.Contains(string(data), `"files":2`) {
		t.Fatalf("apt listing should include the remote with cache stats: %s", data)
	}
	// Upstream down: stale index still served, uncached file fails cleanly.
	up.Close()
	time.Sleep(1100 * time.Millisecond)
	resp, _ = e.do(http.MethodGet, "/apt/ubuntu/dists/jammy/InRelease", "", nil)
	if resp.StatusCode != 200 || resp.Header.Get("X-Cache") != "STALE" {
		t.Fatalf("stale index: %d %s", resp.StatusCode, resp.Header.Get("X-Cache"))
	}
	resp, _ = e.do(http.MethodGet, "/apt/ubuntu/pool/main/o/other/other.deb", "", nil)
	if resp.StatusCode != 502 {
		t.Fatalf("uncached with upstream down should be 502, got %d", resp.StatusCode)
	}
}

// newSharedEnv builds a second handler over the same data directory, like a
// second replica sharing an NFS volume.
func newSharedEnv(t *testing.T, storageDir string) *env {
	t.Helper()
	cfg := &config.Config{
		VulnGateInitiallyOff: true, TrivyPath: "/nonexistent/trivy", GrypePath: "/nonexistent/grype",
		StorageDir: storageDir, AuditLogDir: storageDir + "/audit", Host: "127.0.0.1",
		JWTSecret: "test-secret", JWTExpiry: time.Hour, AdminUser: "admin", AdminPassword: "admin123",
		AllowAnonymousRead: true, CORSAllowOrigin: "*", LFSThreshold: 1024, StorageBackend: "local", GCGrace: 24 * time.Hour, ExportSplitBytes: 2 << 30,
	}
	h, err := Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &env{t: t, srv: srv, client: srv.Client()}
}

func TestMultiReplicaSharedStorage(t *testing.T) {
	dir := t.TempDir()
	a := newSharedEnv(t, dir)
	b := newSharedEnv(t, dir)
	adminA := a.login("admin", "admin123")

	// A user created on replica A can log in on replica B straight away.
	resp, data := a.do(http.MethodPost, "/api/users", adminA, map[string]interface{}{"username": "dev", "email": "d@x", "password": "devpass123", "role": "user"})
	if resp.StatusCode != 201 {
		t.Fatalf("create user on A: %d %s", resp.StatusCode, data)
	}
	devB := b.login("dev", "devpass123")

	// A repository created on B is visible on A; a remote added on A is seen on B.
	resp, _ = b.do(http.MethodPost, "/api/repos/create", devB, map[string]string{"name": "shared", "organization": "acme", "type": "model"})
	if resp.StatusCode != 200 {
		t.Fatalf("create repo on B: %d", resp.StatusCode)
	}
	resp, _ = a.do(http.MethodGet, "/api/models/acme/shared", "", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("repo from B not visible on A: %d", resp.StatusCode)
	}
	resp, _ = a.do(http.MethodPost, "/api/remotes", adminA, map[string]interface{}{"name": "hub", "url": "http://127.0.0.1:1", "enabled": false})
	if resp.StatusCode != 201 {
		t.Fatalf("create remote on A: %d", resp.StatusCode)
	}
	resp, data = b.do(http.MethodGet, "/api/remotes", adminA, nil)
	if resp.StatusCode != 200 || !strings.Contains(string(data), `"name":"hub"`) {
		t.Fatalf("remote from A not visible on B: %d %s", resp.StatusCode, data)
	}

	// Concurrent uploads from both replicas to the same repository all land.
	var wg sync.WaitGroup
	errs := make(chan string, 40)
	for i := 0; i < 20; i++ {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			resp, data := a.do(http.MethodPost, fmt.Sprintf("/api/upload/model/acme/shared/a-%d.txt", i), adminA, []byte(fmt.Sprintf("a%d", i)))
			if resp.StatusCode != 201 {
				errs <- fmt.Sprintf("A upload %d: %d %s", i, resp.StatusCode, data)
			}
		}(i)
		go func(i int) {
			defer wg.Done()
			resp, data := b.do(http.MethodPost, fmt.Sprintf("/api/upload/model/acme/shared/b-%d.txt", i), devB, []byte(fmt.Sprintf("b%d", i)))
			if resp.StatusCode != 201 {
				errs <- fmt.Sprintf("B upload %d: %d %s", i, resp.StatusCode, data)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	resp, data = a.do(http.MethodGet, "/api/models/acme/shared/tree/main?recursive=true", "", nil)
	var tree []map[string]interface{}
	decode(t, data, &tree)
	if len(tree) != 40 {
		t.Fatalf("expected 40 files after concurrent uploads from two replicas, got %d", len(tree))
	}
	resp, data = b.do(http.MethodGet, "/acme/shared/resolve/main/a-3.txt", "", nil)
	if resp.StatusCode != 200 || string(data) != "a3" {
		t.Fatalf("file uploaded via A not served by B: %d %q", resp.StatusCode, data)
	}

	// Group changes made on A take effect for requests on B.
	resp, _ = a.do(http.MethodPost, "/api/groups", adminA, map[string]interface{}{"name": "team", "permissions": []string{"delete"}, "members": []string{"dev"}})
	if resp.StatusCode != 201 {
		t.Fatalf("create group: %d", resp.StatusCode)
	}
	resp, _ = b.do(http.MethodDelete, "/api/models/acme/shared/files/a-3.txt", devB, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("delete scope granted on A should apply on B: %d", resp.StatusCode)
	}
}

func TestGarbageCollection(t *testing.T) {
	e := newEnv(t)
	admin := e.login("admin", "admin123")
	resp, _ := e.do(http.MethodPost, "/api/repos/create", admin, map[string]string{"name": "r", "organization": "acme", "type": "model"})
	if resp.StatusCode != 200 {
		t.Fatalf("create: %d", resp.StatusCode)
	}
	for _, f := range []string{"keep.txt", "drop.txt"} {
		resp, _ = e.do(http.MethodPost, "/api/upload/model/acme/r/"+f, admin, []byte("content of "+f))
		if resp.StatusCode != 201 {
			t.Fatalf("upload %s: %d", f, resp.StatusCode)
		}
	}
	resp, _ = e.do(http.MethodDelete, "/api/models/acme/r/files/drop.txt", admin, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("delete file: %d", resp.StatusCode)
	}

	resp, _ = e.do(http.MethodPost, "/api/storage/gc?dryRun=true", "", nil)
	if resp.StatusCode != 401 {
		t.Fatalf("anonymous gc should be 401, got %d", resp.StatusCode)
	}
	// Default grace protects young blobs.
	resp, data := e.do(http.MethodPost, "/api/storage/gc?dryRun=true", admin, nil)
	var rep struct {
		ScannedBlobs, Referenced, Candidates, SkippedRecent, Removed int
		DryRun                                                       bool
	}
	decode(t, data, &rep)
	if resp.StatusCode != 200 || rep.SkippedRecent != 1 || rep.Candidates != 0 {
		t.Fatalf("dry run with grace: %d %s", resp.StatusCode, data)
	}
	// Zero grace: the orphan is a candidate but a dry run keeps it.
	resp, data = e.do(http.MethodPost, "/api/storage/gc?dryRun=true&grace=0s", admin, nil)
	decode(t, data, &rep)
	if rep.Candidates != 1 || rep.Removed != 0 || !rep.DryRun || rep.Referenced < 1 {
		t.Fatalf("dry run: %s", data)
	}
	resp, data = e.do(http.MethodPost, "/api/storage/gc?grace=0s", admin, nil)
	decode(t, data, &rep)
	if resp.StatusCode != 200 || rep.Removed != 1 {
		t.Fatalf("gc run: %d %s", resp.StatusCode, data)
	}
	resp, data = e.do(http.MethodGet, "/acme/r/resolve/main/keep.txt", "", nil)
	if resp.StatusCode != 200 || string(data) != "content of keep.txt" {
		t.Fatalf("referenced blob must survive gc: %d %q", resp.StatusCode, data)
	}
	wantBackend := `"backend":"local`
	if os.Getenv("HF_TEST_S3_ENDPOINT") != "" {
		wantBackend = `"backend":"s3`
	}
	resp, data = e.do(http.MethodGet, "/api/storage", admin, nil)
	if resp.StatusCode != 200 || !strings.Contains(string(data), wantBackend) || !strings.Contains(string(data), `"removed":1`) {
		t.Fatalf("storage info should carry the last run: %d %s", resp.StatusCode, data)
	}
	resp, data = e.do(http.MethodPost, "/api/storage/gc?dryRun=true&grace=0s", admin, nil)
	decode(t, data, &rep)
	if rep.Candidates != 0 {
		t.Fatalf("second pass should find nothing: %s", data)
	}
}

func waitJob(t *testing.T, e *env, token, id string) map[string]interface{} {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		_, data := e.do(http.MethodGet, "/api/transfer/jobs/"+id+"?wait=true", token, nil)
		var job map[string]interface{}
		decode(t, data, &job)
		if job["status"] != "running" {
			return job
		}
	}
	t.Fatalf("job %s did not finish", id)
	return nil
}

func TestAirGapExportImport(t *testing.T) {
	src := newSharedEnv(t, t.TempDir()) // connected side
	dst := newSharedEnv(t, t.TempDir()) // air-gapped side
	adminS := src.login("admin", "admin123")
	adminD := dst.login("admin", "admin123")
	bundleDir := t.TempDir()

	// Content on the source: a model with two files (big enough to split),
	// an APT repository, and a HuggingFace remote cache with one file.
	resp, _ := src.do(http.MethodPost, "/api/repos/create", adminS, map[string]string{"name": "m", "organization": "acme", "type": "model"})
	if resp.StatusCode != 200 {
		t.Fatalf("create: %d", resp.StatusCode)
	}
	big1 := bytes.Repeat([]byte("1"), 700*1024)
	big2 := bytes.Repeat([]byte("2"), 700*1024)
	for name, body := range map[string][]byte{"a.bin": big1, "b.bin": big2, "README.md": []byte("# m")} {
		resp, _ = src.do(http.MethodPost, "/api/upload/model/acme/m/"+name, adminS, body)
		if resp.StatusCode != 201 {
			t.Fatalf("upload %s: %d", name, resp.StatusCode)
		}
	}
	resp, _ = src.do(http.MethodPost, "/api/apt/repos", adminS, map[string]interface{}{"name": "tools"})
	if resp.StatusCode != 201 {
		t.Fatalf("apt repo: %d", resp.StatusCode)
	}
	resp, _ = src.do(http.MethodPut, "/apt/tools/upload/x.deb?distribution=jammy", adminS, buildDeb(t, "hello", "1.0", "amd64"))
	if resp.StatusCode != 201 {
		t.Fatalf("apt upload: %d", resp.StatusCode)
	}
	sha := strings.Repeat("cd", 20)
	hub, _ := fakeHub(t, sha, map[string]string{"config.json": `{"cached": true}`, "model.bin": strings.Repeat("w", 2000)})
	resp, _ = src.do(http.MethodPost, "/api/remotes", adminS, map[string]interface{}{"name": "hub", "url": hub.URL})
	if resp.StatusCode != 201 {
		t.Fatalf("remote: %d", resp.StatusCode)
	}
	resp, _ = src.do(http.MethodGet, "/up/tiny/resolve/main/config.json", "", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("prime cache: %d", resp.StatusCode)
	}

	// Admin only.
	resp, _ = src.do(http.MethodPost, "/api/transfer/exports", "", map[string]interface{}{})
	if resp.StatusCode != 401 {
		t.Fatalf("anonymous export should be 401, got %d", resp.StatusCode)
	}
	// Destination with a 1 MiB split; too small is rejected.
	resp, _ = src.do(http.MethodPost, "/api/transfer/destinations", adminS, map[string]interface{}{"name": "usb", "type": "local", "path": bundleDir, "splitBytes": 1000})
	if resp.StatusCode != 400 {
		t.Fatalf("tiny split should be 400, got %d", resp.StatusCode)
	}
	resp, data := src.do(http.MethodPost, "/api/transfer/destinations", adminS, map[string]interface{}{"name": "usb", "type": "local", "path": bundleDir, "splitBytes": 1 << 20})
	if resp.StatusCode != 201 {
		t.Fatalf("destination: %d %s", resp.StatusCode, data)
	}
	resp, data = src.do(http.MethodPost, "/api/transfer/destinations/usb/test", adminS, nil)
	if resp.StatusCode != 200 || !strings.Contains(string(data), `"ok":true`) {
		t.Fatalf("test destination: %d %s", resp.StatusCode, data)
	}

	// First export is full and splits into parts.
	resp, data = src.do(http.MethodPost, "/api/transfer/exports", adminS, map[string]interface{}{"destination": "usb", "label": "initial"})
	if resp.StatusCode != 202 {
		t.Fatalf("export: %d %s", resp.StatusCode, data)
	}
	var job map[string]interface{}
	decode(t, data, &job)
	job = waitJob(t, src, adminS, job["id"].(string))
	if job["status"] != "done" {
		t.Fatalf("export job: %v", job)
	}
	b1 := job["bundle"].(map[string]interface{})
	if b1["mode"] != "full" || len(b1["parts"].([]interface{})) < 2 || b1["blobs"].(float64) < 5 {
		t.Fatalf("bundle 1: %v", b1)
	}
	files, _ := os.ReadDir(bundleDir)
	var names []string
	for _, f := range files {
		names = append(names, f.Name())
	}
	if !strings.Contains(strings.Join(names, ","), ".tar.part0002") || !strings.Contains(strings.Join(names, ","), ".sha256") {
		t.Fatalf("bundle files: %v", names)
	}

	// Air-gapped side sees the bundle, imports it, and serves everything.
	resp, data = dst.do(http.MethodGet, "/api/transfer/bundles?path="+bundleDir, adminD, nil)
	if resp.StatusCode != 200 || !strings.Contains(string(data), `"imported":false`) {
		t.Fatalf("list bundles: %d %s", resp.StatusCode, data)
	}
	resp, data = dst.do(http.MethodPost, "/api/transfer/imports", adminD, map[string]interface{}{"path": bundleDir})
	if resp.StatusCode != 202 {
		t.Fatalf("import: %d %s", resp.StatusCode, data)
	}
	decode(t, data, &job)
	job = waitJob(t, dst, adminD, job["id"].(string))
	if job["status"] != "done" {
		t.Fatalf("import job: %v", job)
	}
	rep := job["import"].(map[string]interface{})
	if rep["missing"].(float64) != 0 || rep["repositories"].(float64) != 1 || rep["aptRepos"].(float64) != 1 || rep["remoteCaches"].(float64) != 1 {
		t.Fatalf("import report: %v", rep)
	}
	resp, data = dst.do(http.MethodGet, "/acme/m/resolve/main/a.bin", "", nil)
	if resp.StatusCode != 200 || !bytes.Equal(data, big1) {
		t.Fatalf("imported file: %d len=%d", resp.StatusCode, len(data))
	}
	resp, data = dst.do(http.MethodGet, "/apt/tools/dists/jammy/InRelease", "", nil)
	if resp.StatusCode != 200 || !strings.Contains(string(data), "BEGIN PGP SIGNED MESSAGE") {
		t.Fatalf("imported apt index: %d", resp.StatusCode)
	}
	resp, data = dst.do(http.MethodGet, "/apt/tools/pool/main/h/hello/hello_1.0_amd64.deb", "", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("imported deb: %d", resp.StatusCode)
	}
	// The remote cache is served offline: cached file works, uncached file is a clean 404, no upstream contact.
	resp, data = dst.do(http.MethodGet, "/api/remotes", adminD, nil)
	if !strings.Contains(string(data), `"offline":true`) {
		t.Fatalf("imported remote should be offline: %s", data)
	}
	resp, data = dst.do(http.MethodGet, "/up/tiny/resolve/main/config.json", "", nil)
	if resp.StatusCode != 200 || string(data) != `{"cached": true}` || resp.Header.Get("X-Cache") != "HIT" {
		t.Fatalf("offline cached file: %d %s %s", resp.StatusCode, data, resp.Header.Get("X-Cache"))
	}
	resp, _ = dst.do(http.MethodGet, "/up/tiny/resolve/main/model.bin", "", nil)
	if resp.StatusCode != 404 {
		t.Fatalf("offline uncached file should be 404, got %d", resp.StatusCode)
	}

	// Incremental: one new file on the source yields a bundle with one blob.
	resp, _ = src.do(http.MethodPost, "/api/upload/model/acme/m/new.txt", adminS, []byte("delta"))
	if resp.StatusCode != 201 {
		t.Fatalf("upload new: %d", resp.StatusCode)
	}
	resp, data = src.do(http.MethodPost, "/api/transfer/exports", adminS, map[string]interface{}{"destination": "usb"})
	decode(t, data, &job)
	job = waitJob(t, src, adminS, job["id"].(string))
	b2 := job["bundle"].(map[string]interface{})
	if b2["mode"] != "incremental" || b2["blobs"].(float64) != 1 || b2["baselineId"] != b1["id"] {
		t.Fatalf("bundle 2: %v", b2)
	}
	// A fresh instance refuses the delta without its baseline unless forced.
	fresh := newSharedEnv(t, t.TempDir())
	adminF := fresh.login("admin", "admin123")
	resp, data = fresh.do(http.MethodPost, "/api/transfer/imports", adminF, map[string]interface{}{"path": bundleDir, "bundleId": b2["id"]})
	decode(t, data, &job)
	job = waitJob(t, fresh, adminF, job["id"].(string))
	if job["status"] != "failed" || !strings.Contains(job["error"].(string), "has not been imported") {
		t.Fatalf("delta without baseline should fail: %v", job)
	}
	resp, data = fresh.do(http.MethodPost, "/api/transfer/imports", adminF, map[string]interface{}{"path": bundleDir, "bundleId": b2["id"], "force": true})
	decode(t, data, &job)
	job = waitJob(t, fresh, adminF, job["id"].(string))
	if job["status"] != "done" || job["import"].(map[string]interface{})["missing"].(float64) == 0 {
		t.Fatalf("forced delta should report missing blobs: %v", job)
	}
	// The air-gapped side picks the next unimported bundle automatically.
	resp, data = dst.do(http.MethodPost, "/api/transfer/imports", adminD, map[string]interface{}{"path": bundleDir})
	decode(t, data, &job)
	job = waitJob(t, dst, adminD, job["id"].(string))
	if job["status"] != "done" || job["import"].(map[string]interface{})["bundleId"] != b2["id"] || job["import"].(map[string]interface{})["missing"].(float64) != 0 {
		t.Fatalf("delta import: %v", job)
	}
	resp, data = dst.do(http.MethodGet, "/acme/m/resolve/main/new.txt", "", nil)
	if resp.StatusCode != 200 || string(data) != "delta" {
		t.Fatalf("delta file: %d %q", resp.StatusCode, data)
	}
	resp, data = dst.do(http.MethodGet, "/api/transfer/imports", adminD, nil)
	if !strings.Contains(string(data), b1["id"].(string)) || !strings.Contains(string(data), b2["id"].(string)) {
		t.Fatalf("import history: %s", data)
	}
	// Resetting delta tracking makes the next export full again.
	resp, _ = src.do(http.MethodPost, "/api/transfer/exports/reset", adminS, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("reset: %d", resp.StatusCode)
	}
	resp, data = src.do(http.MethodPost, "/api/transfer/exports", adminS, map[string]interface{}{"destination": "usb", "mode": "incremental"})
	decode(t, data, &job)
	job = waitJob(t, src, adminS, job["id"].(string))
	if b3 := job["bundle"].(map[string]interface{}); b3["blobs"].(float64) < 6 {
		t.Fatalf("after reset the export should carry every blob: %v", b3)
	}
}
