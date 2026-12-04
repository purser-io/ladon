package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"ladon/internal/certs"
)

// Discovery is the subset of the provider metadata we use.
type Discovery struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	UserinfoEndpoint      string   `json:"userinfo_endpoint"`
	JWKSURI               string   `json:"jwks_uri"`
	EndSessionEndpoint    string   `json:"end_session_endpoint"`
	ScopesSupported       []string `json:"scopes_supported"`
	ClaimsSupported       []string `json:"claims_supported"`
	CodeChallengeMethods  []string `json:"code_challenge_methods_supported"`
}

// Provider talks to one IdP. It caches discovery and JWKS documents.
type Provider struct {
	cfg    Config
	client *http.Client

	mu       sync.Mutex
	disc     *Discovery
	discAt   time.Time
	keys     map[string]crypto.PublicKey
	keysAt   time.Time
	issuerOK string
}

// NewProvider creates a provider for cfg.
func NewProvider(cfg Config) *Provider {
	tr := certs.NewTransportWith(certs.Options{InsecureSkipVerify: cfg.InsecureSkipVerify})
	return &Provider{cfg: cfg, client: &http.Client{Timeout: 15 * time.Second, Transport: tr}}
}

// DiscoveryURL returns the well-known URL for the issuer.
func DiscoveryURL(issuer string) string {
	return strings.TrimRight(issuer, "/") + "/.well-known/openid-configuration"
}

// Discover fetches (or returns the cached) provider metadata.
func (p *Provider) Discover(ctx context.Context) (*Discovery, error) {
	p.mu.Lock()
	if p.disc != nil && time.Since(p.discAt) < time.Hour {
		d := *p.disc
		p.mu.Unlock()
		return &d, nil
	}
	p.mu.Unlock()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, DiscoveryURL(p.cfg.IssuerURL), nil)
	if err != nil {
		return nil, err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("discovery: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("discovery: %s returned %d", req.URL, resp.StatusCode)
	}
	var d Discovery
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&d); err != nil {
		return nil, fmt.Errorf("discovery: %w", err)
	}
	if d.AuthorizationEndpoint == "" || d.TokenEndpoint == "" || d.JWKSURI == "" {
		return nil, errors.New("discovery: document lacks authorization, token or jwks endpoints")
	}
	// Issuers must match up to a trailing slash (Authentik uses one).
	if strings.TrimRight(d.Issuer, "/") != strings.TrimRight(p.cfg.IssuerURL, "/") {
		return nil, fmt.Errorf("discovery: issuer mismatch: configured %q, document says %q", p.cfg.IssuerURL, d.Issuer)
	}
	p.mu.Lock()
	p.disc, p.discAt = &d, time.Now()
	p.mu.Unlock()
	return &d, nil
}

// PKCE holds a code verifier and its S256 challenge.
type PKCE struct{ Verifier, Challenge string }

// NewPKCE generates a verifier/challenge pair.
func NewPKCE() PKCE {
	buf := make([]byte, 32)
	_, _ = rand.Read(buf)
	v := base64.RawURLEncoding.EncodeToString(buf)
	sum := sha256.Sum256([]byte(v))
	return PKCE{Verifier: v, Challenge: base64.RawURLEncoding.EncodeToString(sum[:])}
}

// RandomString returns n random bytes, URL-safe base64 encoded.
func RandomString(n int) string {
	buf := make([]byte, n)
	_, _ = rand.Read(buf)
	return base64.RawURLEncoding.EncodeToString(buf)
}

// AuthURL builds the authorization request.
func (p *Provider) AuthURL(ctx context.Context, redirectURI, state, nonce string, pk PKCE) (string, error) {
	d, err := p.Discover(ctx)
	if err != nil {
		return "", err
	}
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {p.cfg.ClientID},
		"redirect_uri":          {redirectURI},
		"scope":                 {p.cfg.Scopes},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge":        {pk.Challenge},
		"code_challenge_method": {"S256"},
	}
	sep := "?"
	if strings.Contains(d.AuthorizationEndpoint, "?") {
		sep = "&"
	}
	return d.AuthorizationEndpoint + sep + q.Encode(), nil
}

// Tokens is the token endpoint response.
type Tokens struct {
	AccessToken string `json:"access_token"`
	IDToken     string `json:"id_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int64  `json:"expires_in"`
	Error       string `json:"error"`
	ErrorDesc   string `json:"error_description"`
}

// Exchange redeems the authorization code.
func (p *Provider) Exchange(ctx context.Context, code, redirectURI, verifier string) (*Tokens, error) {
	d, err := p.Discover(ctx)
	if err != nil {
		return nil, err
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"client_id":     {p.cfg.ClientID},
		"code_verifier": {verifier},
	}
	if p.cfg.ClientSecret != "" {
		form.Set("client_secret", p.cfg.ClientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("token exchange: %w", err)
	}
	defer resp.Body.Close()
	var t Tokens
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&t); err != nil {
		return nil, fmt.Errorf("token exchange: %s returned %d", d.TokenEndpoint, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK || t.Error != "" {
		msg := t.Error
		if t.ErrorDesc != "" {
			msg += ": " + t.ErrorDesc
		}
		if msg == "" {
			msg = fmt.Sprintf("status %d", resp.StatusCode)
		}
		return nil, fmt.Errorf("token exchange failed: %s", msg)
	}
	if t.IDToken == "" {
		return nil, errors.New("token exchange: no id_token in response (is the openid scope allowed?)")
	}
	return &t, nil
}

// Claims is a decoded token payload.
type Claims map[string]interface{}

// String returns the claim at a dotted path as a string.
func (c Claims) String(path string) string {
	v := c.Get(path)
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return fmt.Sprintf("%.0f", t)
	case bool:
		return fmt.Sprintf("%t", t)
	}
	return ""
}

// Strings returns the claim at a dotted path as a list of strings.
func (c Claims) Strings(path string) []string {
	switch t := c.Get(path).(type) {
	case []interface{}:
		out := make([]string, 0, len(t))
		for _, v := range t {
			if s, ok := v.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case string:
		if t == "" {
			return nil
		}
		return strings.Fields(strings.ReplaceAll(t, ",", " "))
	}
	return nil
}

// Get resolves a dotted path such as realm_access.roles.
func (c Claims) Get(path string) interface{} {
	var cur interface{} = map[string]interface{}(c)
	for _, part := range strings.Split(path, ".") {
		m, ok := cur.(map[string]interface{})
		if !ok {
			return nil
		}
		cur, ok = m[part]
		if !ok {
			return nil
		}
	}
	return cur
}

func decodeSegment(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

// VerifyIDToken checks signature, issuer, audience, expiry and nonce.
func (p *Provider) VerifyIDToken(ctx context.Context, raw, nonce string) (Claims, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, errors.New("id_token: malformed")
	}
	hdrRaw, err := decodeSegment(parts[0])
	if err != nil {
		return nil, errors.New("id_token: bad header")
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hdrRaw, &hdr); err != nil {
		return nil, errors.New("id_token: bad header")
	}
	sig, err := decodeSegment(parts[2])
	if err != nil {
		return nil, errors.New("id_token: bad signature encoding")
	}
	key, err := p.key(ctx, hdr.Kid, false)
	if err != nil {
		return nil, err
	}
	signed := []byte(parts[0] + "." + parts[1])
	if err := verifySignature(hdr.Alg, key, signed, sig); err != nil {
		// Keys may have rotated; refresh once.
		if key, err2 := p.key(ctx, hdr.Kid, true); err2 == nil {
			err = verifySignature(hdr.Alg, key, signed, sig)
		}
		if err != nil {
			return nil, fmt.Errorf("id_token: %w", err)
		}
	}
	payload, err := decodeSegment(parts[1])
	if err != nil {
		return nil, errors.New("id_token: bad payload")
	}
	var claims Claims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, errors.New("id_token: bad payload")
	}
	if strings.TrimRight(claims.String("iss"), "/") != strings.TrimRight(p.cfg.IssuerURL, "/") {
		return nil, fmt.Errorf("id_token: issuer %q does not match %q", claims.String("iss"), p.cfg.IssuerURL)
	}
	audOK := false
	switch a := claims["aud"].(type) {
	case string:
		audOK = a == p.cfg.ClientID
	case []interface{}:
		for _, v := range a {
			if s, ok := v.(string); ok && s == p.cfg.ClientID {
				audOK = true
			}
		}
	}
	if !audOK {
		return nil, errors.New("id_token: audience does not include this client")
	}
	if azp := claims.String("azp"); azp != "" && azp != p.cfg.ClientID {
		return nil, errors.New("id_token: authorized party mismatch")
	}
	exp, _ := claims["exp"].(float64)
	if exp == 0 || time.Now().Unix() > int64(exp)+60 {
		return nil, errors.New("id_token: expired")
	}
	if nonce != "" && claims.String("nonce") != nonce {
		return nil, errors.New("id_token: nonce mismatch")
	}
	return claims, nil
}

// Userinfo fetches additional claims with the access token.
func (p *Provider) Userinfo(ctx context.Context, accessToken string) (Claims, error) {
	d, err := p.Discover(ctx)
	if err != nil {
		return nil, err
	}
	if d.UserinfoEndpoint == "" {
		return Claims{}, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.UserinfoEndpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("userinfo: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("userinfo: status %d", resp.StatusCode)
	}
	var c Claims
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&c); err != nil {
		return nil, fmt.Errorf("userinfo: %w", err)
	}
	return c, nil
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func (p *Provider) key(ctx context.Context, kid string, force bool) (crypto.PublicKey, error) {
	p.mu.Lock()
	fresh := p.keys != nil && time.Since(p.keysAt) < 24*time.Hour
	if fresh && !force {
		if k, ok := p.keys[kid]; ok {
			p.mu.Unlock()
			return k, nil
		}
		if kid == "" && len(p.keys) == 1 {
			for _, k := range p.keys {
				p.mu.Unlock()
				return k, nil
			}
		}
		// Unknown kid: fall through and refetch (rotation), but at most once a minute.
		if time.Since(p.keysAt) < time.Minute && !force {
			p.mu.Unlock()
			return nil, fmt.Errorf("id_token: unknown signing key %q", kid)
		}
	}
	p.mu.Unlock()
	d, err := p.Discover(ctx)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.JWKSURI, nil)
	if err != nil {
		return nil, err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	defer resp.Body.Close()
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&set); err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	keys := map[string]crypto.PublicKey{}
	for _, k := range set.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		pub, err := k.public()
		if err != nil {
			continue
		}
		keys[k.Kid] = pub
	}
	p.mu.Lock()
	p.keys, p.keysAt = keys, time.Now()
	p.mu.Unlock()
	if k, ok := keys[kid]; ok {
		return k, nil
	}
	if kid == "" && len(keys) == 1 {
		for _, k := range keys {
			return k, nil
		}
	}
	return nil, fmt.Errorf("id_token: unknown signing key %q", kid)
}

func (k jwk) public() (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		n, err := decodeSegment(k.N)
		if err != nil {
			return nil, err
		}
		e, err := decodeSegment(k.E)
		if err != nil {
			return nil, err
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}, nil
	case "EC":
		var curve elliptic.Curve
		switch k.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return nil, fmt.Errorf("unsupported curve %s", k.Crv)
		}
		x, err := decodeSegment(k.X)
		if err != nil {
			return nil, err
		}
		y, err := decodeSegment(k.Y)
		if err != nil {
			return nil, err
		}
		return &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}, nil
	}
	return nil, fmt.Errorf("unsupported key type %s", k.Kty)
}

func verifySignature(alg string, key crypto.PublicKey, signed, sig []byte) error {
	var h crypto.Hash
	switch alg {
	case "RS256", "ES256", "PS256":
		h = crypto.SHA256
	case "RS384", "ES384", "PS384":
		h = crypto.SHA384
	case "RS512", "ES512", "PS512":
		h = crypto.SHA512
	default:
		return fmt.Errorf("unsupported signing algorithm %q", alg)
	}
	var digest []byte
	switch h {
	case crypto.SHA256:
		d := sha256.Sum256(signed)
		digest = d[:]
	case crypto.SHA384:
		d := sha512.Sum384(signed)
		digest = d[:]
	default:
		d := sha512.Sum512(signed)
		digest = d[:]
	}
	switch k := key.(type) {
	case *rsa.PublicKey:
		if strings.HasPrefix(alg, "PS") {
			return rsa.VerifyPSS(k, h, digest, sig, nil)
		}
		if !strings.HasPrefix(alg, "RS") {
			return errors.New("algorithm does not match key type")
		}
		return rsa.VerifyPKCS1v15(k, h, digest, sig)
	case *ecdsa.PublicKey:
		if !strings.HasPrefix(alg, "ES") {
			return errors.New("algorithm does not match key type")
		}
		n := (k.Curve.Params().BitSize + 7) / 8
		if len(sig) != 2*n {
			return errors.New("bad ECDSA signature length")
		}
		r := new(big.Int).SetBytes(sig[:n])
		s := new(big.Int).SetBytes(sig[n:])
		if !ecdsa.Verify(k, digest, r, s) {
			return errors.New("signature verification failed")
		}
		return nil
	}
	return errors.New("unsupported key")
}

// Identity is what we learn about the user from the IdP.
type Identity struct {
	Subject  string
	Username string
	Email    string
	Name     string
	Groups   []string
}

// IdentityFrom extracts the mapped identity from token (and userinfo) claims.
func (c Config) IdentityFrom(claims Claims, userinfo Claims) Identity {
	merged := Claims{}
	for k, v := range userinfo {
		merged[k] = v
	}
	for k, v := range claims {
		merged[k] = v
	}
	id := Identity{Subject: merged.String("sub"), Email: merged.String(c.EmailClaim), Name: merged.String("name")}
	id.Username = merged.String(c.UsernameClaim)
	if id.Username == "" {
		id.Username = merged.String("preferred_username")
	}
	if id.Username == "" && id.Email != "" {
		id.Username = strings.SplitN(id.Email, "@", 2)[0]
	}
	if id.Username == "" {
		id.Username = id.Subject
	}
	groups := merged.Strings(c.GroupsClaim)
	if groups == nil && userinfo != nil {
		groups = userinfo.Strings(c.GroupsClaim)
	}
	for _, g := range groups {
		g = strings.TrimPrefix(strings.TrimSpace(g), "/") // Keycloak group paths
		if g != "" {
			id.Groups = append(id.Groups, g)
		}
	}
	return id
}
