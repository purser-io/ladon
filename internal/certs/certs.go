// Package certs builds the TLS trust store used for every outbound
// connection (remotes, S3, OIDC, webhooks): the system roots plus any
// custom certificate authorities from files or directories. Sources are
// re-read when they change on disk, so certificates mounted from a
// Kubernetes Secret (for example via External Secrets) take effect
// without a restart.
package certs

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// CheckInterval bounds how often sources are re-stat'ed.
var CheckInterval = 30 * time.Second

// Info describes one loaded custom CA certificate.
type Info struct {
	Subject   string    `json:"subject"`
	Issuer    string    `json:"issuer"`
	NotBefore time.Time `json:"notBefore"`
	NotAfter  time.Time `json:"notAfter"`
	Source    string    `json:"source"`
	IsCA      bool      `json:"isCA"`
}

// Status reports the trust store state for administrators.
type Status struct {
	Sources      []string  `json:"sources"`
	Certificates []Info    `json:"certificates"`
	Warnings     []string  `json:"warnings,omitempty"`
	LoadedAt     time.Time `json:"loadedAt"`
}

type state struct {
	pool     *x509.CertPool
	infos    []Info
	warnings []string
	stamp    string
	loadedAt time.Time
}

var (
	mu       sync.RWMutex
	sources  []string
	current  *state
	lastStat time.Time
)

// SetSources configures the custom CA files/directories and loads them.
func SetSources(paths []string) {
	var clean []string
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p != "" {
			clean = append(clean, p)
		}
	}
	mu.Lock()
	sources = clean
	current = load(clean)
	lastStat = time.Now()
	mu.Unlock()
	if len(clean) > 0 {
		log.Printf("tls: trusting system roots plus %d custom CA certificate(s) from %s", len(current.infos), strings.Join(clean, ", "))
		for _, w := range current.warnings {
			log.Printf("tls: %s", w)
		}
	}
}

// Sources returns the configured source paths.
func Sources() []string {
	mu.RLock()
	defer mu.RUnlock()
	return append([]string{}, sources...)
}

// Pool returns the current certificate pool (refreshing if sources changed).
func Pool() *x509.CertPool {
	return refresh().pool
}

// Current returns the trust store status.
func Current() Status {
	st := refresh()
	return Status{Sources: Sources(), Certificates: append([]Info{}, st.infos...), Warnings: append([]string{}, st.warnings...), LoadedAt: st.loadedAt}
}

func stamp(paths []string) string {
	var parts []string
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			parts = append(parts, p+":missing")
			continue
		}
		if !info.IsDir() {
			parts = append(parts, fmt.Sprintf("%s:%d:%d", p, info.Size(), info.ModTime().UnixNano()))
			continue
		}
		entries, _ := os.ReadDir(p)
		for _, e := range entries {
			fi, err := e.Info()
			if err != nil || fi.IsDir() {
				continue
			}
			// Follow symlinks (Kubernetes secret mounts use ..data links).
			if fi.Mode()&os.ModeSymlink != 0 {
				if real, err := os.Stat(filepath.Join(p, e.Name())); err == nil {
					fi = real
				}
			}
			parts = append(parts, fmt.Sprintf("%s/%s:%d:%d", p, e.Name(), fi.Size(), fi.ModTime().UnixNano()))
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, "|")
}

func refresh() *state {
	mu.RLock()
	st, paths, checked := current, sources, lastStat
	mu.RUnlock()
	if st == nil {
		mu.Lock()
		if current == nil {
			current = load(sources)
			lastStat = time.Now()
		}
		st = current
		mu.Unlock()
		return st
	}
	if len(paths) == 0 || time.Since(checked) < CheckInterval {
		return st
	}
	mu.Lock()
	defer mu.Unlock()
	lastStat = time.Now()
	if s := stamp(sources); s != current.stamp {
		current = load(sources)
		log.Printf("tls: custom CA sources changed; now trusting %d custom certificate(s)", len(current.infos))
		for _, w := range current.warnings {
			log.Printf("tls: %s", w)
		}
	}
	return current
}

func load(paths []string) *state {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	st := &state{pool: pool, stamp: stamp(paths), loadedAt: time.Now().UTC()}
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			st.warnings = append(st.warnings, fmt.Sprintf("%s: %v", p, err))
			continue
		}
		var files []string
		if info.IsDir() {
			entries, _ := os.ReadDir(p)
			for _, e := range entries {
				if strings.HasPrefix(e.Name(), ".") { // ..data, ..timestamp
					continue
				}
				if fi, err := os.Stat(filepath.Join(p, e.Name())); err == nil && !fi.IsDir() {
					files = append(files, filepath.Join(p, e.Name()))
				}
			}
		} else {
			files = []string{p}
		}
		for _, f := range files {
			data, err := os.ReadFile(f)
			if err != nil {
				st.warnings = append(st.warnings, fmt.Sprintf("%s: %v", f, err))
				continue
			}
			n := 0
			for {
				var block *pem.Block
				block, data = pem.Decode(data)
				if block == nil {
					break
				}
				if block.Type != "CERTIFICATE" {
					continue
				}
				cert, err := x509.ParseCertificate(block.Bytes)
				if err != nil {
					st.warnings = append(st.warnings, fmt.Sprintf("%s: %v", f, err))
					continue
				}
				pool.AddCert(cert)
				n++
				st.infos = append(st.infos, Info{Subject: cert.Subject.String(), Issuer: cert.Issuer.String(), NotBefore: cert.NotBefore, NotAfter: cert.NotAfter, Source: f, IsCA: cert.IsCA})
				if time.Now().After(cert.NotAfter) {
					st.warnings = append(st.warnings, fmt.Sprintf("%s: certificate %q expired on %s", f, cert.Subject.CommonName, cert.NotAfter.Format("2006-01-02")))
				}
			}
			if n == 0 {
				st.warnings = append(st.warnings, fmt.Sprintf("%s: no PEM certificates found", f))
			}
		}
	}
	return st
}

// Options tune a transport.
type Options struct {
	// InsecureSkipVerify disables certificate verification (lab use only).
	InsecureSkipVerify bool
}

// Transport is an http.RoundTripper whose root CAs follow the configured
// sources. It is safe for concurrent use.
type Transport struct {
	opts Options
	mu   sync.Mutex
	pool *x509.CertPool
	tr   *http.Transport
}

// NewTransport returns a transport trusting system roots plus custom CAs.
func NewTransport() *Transport { return NewTransportWith(Options{}) }

// NewTransportWith returns a transport with options.
func NewTransportWith(opts Options) *Transport { return &Transport{opts: opts} }

func (t *Transport) transport() *http.Transport {
	pool := Pool()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.tr != nil && t.pool == pool {
		return t.tr
	}
	base := http.DefaultTransport.(*http.Transport).Clone()
	base.TLSClientConfig = &tls.Config{RootCAs: pool, InsecureSkipVerify: t.opts.InsecureSkipVerify, MinVersion: tls.VersionTLS12} //nolint:gosec // admin opt-in
	if old := t.tr; old != nil {
		go old.CloseIdleConnections()
	}
	t.tr, t.pool = base, pool
	return base
}

// RoundTrip implements http.RoundTripper.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	return t.transport().RoundTrip(req)
}

// CloseIdleConnections closes idle connections of the current transport.
func (t *Transport) CloseIdleConnections() {
	t.mu.Lock()
	tr := t.tr
	t.mu.Unlock()
	if tr != nil {
		tr.CloseIdleConnections()
	}
}

// Client returns an http.Client using a reloading transport.
func Client(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: NewTransport()}
}
