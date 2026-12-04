package server

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeIdP is a minimal OpenID Connect provider: discovery, authorize,
// token (with PKCE and client secret checks), JWKS and userinfo.
type fakeIdP struct {
	srv                *httptest.Server
	key                *rsa.PrivateKey
	mu                 sync.Mutex
	codes              map[string]map[string]string // code -> {nonce, challenge, redirect}
	user               map[string]interface{}       // claims for the next login
	tokens             int
	secret             string
	userinfoOnlyGroups bool
}

func newFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIdP{key: key, codes: map[string]map[string]string{}, secret: "s3cret"}
	mux := http.NewServeMux()
	mux.HandleFunc("/realms/main/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		base := f.srv.URL + "/realms/main"
		json.NewEncoder(w).Encode(map[string]interface{}{
			"issuer": base, "authorization_endpoint": base + "/protocol/openid-connect/auth",
			"token_endpoint": base + "/protocol/openid-connect/token", "userinfo_endpoint": base + "/protocol/openid-connect/userinfo",
			"jwks_uri": base + "/protocol/openid-connect/certs", "scopes_supported": []string{"openid", "profile", "email", "groups"},
			"claims_supported": []string{"sub", "email", "preferred_username", "groups"}, "code_challenge_methods_supported": []string{"S256"},
		})
	})
	mux.HandleFunc("/realms/main/protocol/openid-connect/auth", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("client_id") != "ladon" || q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || !strings.Contains(q.Get("scope"), "openid") {
			http.Error(w, "bad authorize request: "+r.URL.RawQuery, 400)
			return
		}
		code := fmt.Sprintf("code-%d", time.Now().UnixNano())
		f.mu.Lock()
		f.codes[code] = map[string]string{"nonce": q.Get("nonce"), "challenge": q.Get("code_challenge"), "redirect": q.Get("redirect_uri")}
		f.mu.Unlock()
		http.Redirect(w, r, q.Get("redirect_uri")+"?code="+code+"&state="+url.QueryEscape(q.Get("state")), http.StatusFound)
	})
	mux.HandleFunc("/realms/main/protocol/openid-connect/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		f.mu.Lock()
		c, ok := f.codes[r.Form.Get("code")]
		delete(f.codes, r.Form.Get("code"))
		f.mu.Unlock()
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		w.Header().Set("Content-Type", "application/json")
		switch {
		case !ok, r.Form.Get("grant_type") != "authorization_code":
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
			return
		case base64.RawURLEncoding.EncodeToString(sum[:]) != c["challenge"]:
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant", "error_description": "PKCE verification failed"})
			return
		case r.Form.Get("client_secret") != f.secret, r.Form.Get("redirect_uri") != c["redirect"]:
			w.WriteHeader(401)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid_client"})
			return
		}
		f.mu.Lock()
		f.tokens++
		claims := map[string]interface{}{
			"iss": f.srv.URL + "/realms/main", "aud": "ladon", "azp": "ladon", "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(), "nonce": c["nonce"],
		}
		for k, v := range f.user {
			if k == "groups" && f.userinfoOnlyGroups {
				continue
			}
			claims[k] = v
		}
		f.mu.Unlock()
		json.NewEncoder(w).Encode(map[string]interface{}{"access_token": "at-" + claims["sub"].(string), "id_token": f.sign(claims), "token_type": "Bearer", "expires_in": 3600})
	})
	mux.HandleFunc("/realms/main/protocol/openid-connect/certs", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]interface{}{"keys": []map[string]string{{
			"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(f.key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(f.key.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("/realms/main/protocol/openid-connect/userinfo", func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer at-") {
			w.WriteHeader(401)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		json.NewEncoder(w).Encode(f.user)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeIdP) sign(claims map[string]interface{}) string {
	hdr, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "k1", "typ": "JWT"})
	body, _ := json.Marshal(claims)
	signed := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(body)
	sum := sha256.Sum256([]byte(signed))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, sum[:])
	return signed + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (f *fakeIdP) issuer() string { return f.srv.URL + "/realms/main" }

// ssoLogin drives the browser part of the flow and returns the final
// redirect target (the UI URL with the token fragment or an sso_error).
func ssoLogin(t *testing.T, e *env, returnTo string) *url.URL {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(e.srv.URL + "/api/auth/oidc/login?return_to=" + url.QueryEscape(returnTo))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 302 {
		t.Fatalf("login start: %d", resp.StatusCode)
	}
	authURL := resp.Header.Get("Location")
	if !strings.Contains(authURL, "/protocol/openid-connect/auth?") || !strings.Contains(authURL, "code_challenge=") {
		t.Fatalf("unexpected authorize redirect: %s", authURL)
	}
	resp, err = client.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 302 {
		t.Fatalf("idp authorize: %d", resp.StatusCode)
	}
	cb := resp.Header.Get("Location")
	if !strings.HasPrefix(cb, e.srv.URL+"/api/auth/oidc/callback?") {
		t.Fatalf("unexpected callback: %s", cb)
	}
	resp, err = client.Get(cb)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 302 {
		t.Fatalf("callback: %d", resp.StatusCode)
	}
	u, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestOIDCLogin(t *testing.T) {
	e := newEnv(t)
	idp := newFakeIdP(t)
	admin := e.login("admin", "admin123")
	e.do(http.MethodPost, "/api/users", admin, map[string]interface{}{"username": "carol", "password": "carolpass1", "scopes": []string{"read"}})
	carol := e.login("carol", "carolpass1")

	// Admin only.
	if resp, _ := e.do(http.MethodPut, "/api/oidc", carol, map[string]interface{}{"enabled": true}); resp.StatusCode != 403 {
		t.Fatalf("non-admin should get 403, got %d", resp.StatusCode)
	}
	if resp, _ := e.do(http.MethodGet, "/api/oidc", "", nil); resp.StatusCode != 401 {
		t.Fatalf("anonymous should get 401, got %d", resp.StatusCode)
	}
	// Disabled by default; the login page sees that and the flow is off.
	resp, data := e.do(http.MethodGet, "/api/auth/oidc", "", nil)
	if resp.StatusCode != 200 || !strings.Contains(string(data), `"enabled":false`) {
		t.Fatalf("status: %d %s", resp.StatusCode, data)
	}
	if resp, _ := e.do(http.MethodGet, "/api/auth/oidc/login", "", nil); resp.StatusCode != 404 {
		t.Fatalf("login while disabled should be 404, got %d", resp.StatusCode)
	}
	// Validation.
	resp, data = e.do(http.MethodPut, "/api/oidc", admin, map[string]interface{}{"enabled": true, "provider": "keycloak", "issuerUrl": "not a url"})
	if resp.StatusCode != 400 {
		t.Fatalf("bad issuer should be 400: %d %s", resp.StatusCode, data)
	}
	// Configure.
	cfg := map[string]interface{}{
		"enabled": true, "provider": "keycloak", "issuerUrl": idp.issuer(), "clientId": "ladon", "clientSecret": "s3cret",
		"adminGroups": []string{"ladon-admins"}, "defaultGroups": []string{"everyone"}, "syncGroups": true, "uiUrl": "http://ui.example",
	}
	resp, data = e.do(http.MethodPut, "/api/oidc", admin, cfg)
	if resp.StatusCode != 200 {
		t.Fatalf("put: %d %s", resp.StatusCode, data)
	}
	var saved map[string]interface{}
	decode(t, data, &saved)
	if saved["clientSecret"] != nil || saved["clientSecretSet"] != true || saved["label"] != "Sign in with Keycloak" || saved["redirectUri"] != e.srv.URL+"/api/auth/oidc/callback" || saved["scopes"] != "openid profile email" {
		t.Fatalf("saved config: %v", saved)
	}
	resp, data = e.do(http.MethodPost, "/api/oidc/test", admin, nil)
	if resp.StatusCode != 200 || !strings.Contains(string(data), `"ok":true`) || !strings.Contains(string(data), idp.issuer()) {
		t.Fatalf("test: %d %s", resp.StatusCode, data)
	}
	resp, data = e.do(http.MethodGet, "/api/auth/oidc", "", nil)
	if !strings.Contains(string(data), `"enabled":true`) || !strings.Contains(string(data), `"displayName":"Sign in with Keycloak"`) {
		t.Fatalf("status: %s", data)
	}

	// Alice logs in: created, groups synced (Keycloak-style paths stripped), admin via group.
	idp.user = map[string]interface{}{"sub": "u-1", "preferred_username": "Alice.Smith", "email": "alice@example.com", "groups": []string{"/ml-team", "/ladon-admins"}}
	final := ssoLogin(t, e, "http://ui.example/models")
	if final.Scheme+"://"+final.Host+final.Path != "http://ui.example/models" {
		t.Fatalf("return target: %s", final)
	}
	frag, _ := url.ParseQuery(final.Fragment)
	token := frag.Get("sso_token")
	if token == "" {
		t.Fatalf("no token in fragment: %s", final)
	}
	resp, data = e.do(http.MethodGet, "/api/whoami-v2", token, nil)
	var who map[string]interface{}
	decode(t, data, &who)
	if resp.StatusCode != 200 || who["username"] != "alice.smith" || who["is_admin"] != true || who["auth_source"] != "oidc" {
		t.Fatalf("whoami: %d %v", resp.StatusCode, who)
	}
	groups := fmt.Sprint(who["groups"])
	if !strings.Contains(groups, "ml-team") || !strings.Contains(groups, "ladon-admins") || !strings.Contains(groups, "everyone") {
		t.Fatalf("groups not synced: %s", groups)
	}
	// SSO accounts have no password.
	if resp, _ := e.do(http.MethodPost, "/api/login", "", map[string]string{"username": "alice.smith", "password": ""}); resp.StatusCode != 401 {
		t.Fatalf("sso user password login should fail, got %d", resp.StatusCode)
	}
	// Second login: admin group removed -> no longer admin; groups come from userinfo only.
	idp.userinfoOnlyGroups = true
	idp.user = map[string]interface{}{"sub": "u-1", "preferred_username": "Alice.Smith", "email": "alice@example.com", "groups": []string{"ml-team"}}
	final = ssoLogin(t, e, "")
	frag, _ = url.ParseQuery(final.Fragment)
	if !strings.HasPrefix(final.String(), "http://ui.example/") || frag.Get("sso_token") == "" {
		t.Fatalf("default return: %s", final)
	}
	_, data = e.do(http.MethodGet, "/api/whoami-v2", frag.Get("sso_token"), nil)
	decode(t, data, &who)
	if who["is_admin"] != false || strings.Contains(fmt.Sprint(who["groups"]), "ladon-admins") || !strings.Contains(fmt.Sprint(who["groups"]), "ml-team") {
		t.Fatalf("second login: %v", who)
	}
	idp.userinfoOnlyGroups = false

	// Open redirects are refused.
	if resp, _ := e.do(http.MethodGet, "/api/auth/oidc/login?return_to=http://evil.example/", "", nil); resp.StatusCode != 400 {
		t.Fatalf("foreign return_to should be 400, got %d", resp.StatusCode)
	}
	// State mismatch / missing cookie are refused.
	if resp, _ := e.do(http.MethodGet, "/api/auth/oidc/callback?code=x&state=y", "", nil); resp.StatusCode != 400 {
		t.Fatalf("callback without cookie should be 400, got %d", resp.StatusCode)
	}

	// Auto-create off: unknown users are turned away with a message.
	cfg["autoCreateUsers"] = false
	e.do(http.MethodPut, "/api/oidc", admin, cfg)
	idp.user = map[string]interface{}{"sub": "u-2", "preferred_username": "bob", "email": "bob@example.com", "groups": []string{}}
	final = ssoLogin(t, e, "")
	if !strings.Contains(final.Query().Get("sso_error"), `no local account for "bob"`) {
		t.Fatalf("expected sso_error, got %s", final)
	}
	// Existing local users can still sign in through the IdP.
	idp.user = map[string]interface{}{"sub": "u-3", "preferred_username": "carol", "groups": []string{}}
	final = ssoLogin(t, e, "")
	frag, _ = url.ParseQuery(final.Fragment)
	if frag.Get("sso_token") == "" {
		t.Fatalf("carol via sso: %s", final)
	}

	// Password login can be switched off for everyone but administrators.
	cfg["allowPasswordLogin"] = false
	e.do(http.MethodPut, "/api/oidc", admin, cfg)
	if resp, data := e.do(http.MethodPost, "/api/login", "", map[string]string{"username": "carol", "password": "carolpass1"}); resp.StatusCode != 403 || !strings.Contains(string(data), "single sign-on") {
		t.Fatalf("password login should be refused: %d %s", resp.StatusCode, data)
	}
	if resp, _ := e.do(http.MethodPost, "/api/login", "", map[string]string{"username": "admin", "password": "admin123"}); resp.StatusCode != 200 {
		t.Fatalf("admin break-glass login should work: %d", resp.StatusCode)
	}
	resp, data = e.do(http.MethodGet, "/api/auth/oidc", "", nil)
	if !strings.Contains(string(data), `"allowPasswordLogin":false`) {
		t.Fatalf("status: %s", data)
	}

	// Wrong client secret is reported, not silently accepted.
	cfg["clientSecret"] = "wrong"
	cfg["allowPasswordLogin"] = true
	e.do(http.MethodPut, "/api/oidc", admin, cfg)
	final = ssoLogin(t, e, "")
	if !strings.Contains(final.Query().Get("sso_error"), "invalid_client") {
		t.Fatalf("expected token exchange error, got %s", final)
	}
	if idp.tokens != 4 {
		t.Fatalf("expected 4 issued tokens, got %d", idp.tokens)
	}
}
