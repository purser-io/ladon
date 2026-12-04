package certs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// selfSigned returns a CA cert PEM and a TLS server using a leaf signed by it.
func selfSigned(t *testing.T, cn string) ([]byte, *httptest.Server) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "127.0.0.1"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), srv
}

func TestCustomCAAndReload(t *testing.T) {
	CheckInterval = 0
	dir := t.TempDir()
	caPEM, srv := selfSigned(t, "Lab Root CA")
	SetSources([]string{dir})
	client := Client(5 * time.Second)

	// Unknown CA: refused.
	if _, err := client.Get(srv.URL); err == nil {
		t.Fatal("expected TLS verification failure before the CA is trusted")
	}
	if st := Current(); len(st.Certificates) != 0 {
		t.Fatalf("expected no certificates, got %v", st.Certificates)
	}
	// Drop the CA into the directory (as a Secret mount would): trusted on the next request.
	if err := os.WriteFile(filepath.Join(dir, "lab-ca.crt"), caPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("expected success after adding the CA: %v", err)
	}
	resp.Body.Close()
	st := Current()
	if len(st.Certificates) != 1 || st.Certificates[0].Subject != "CN=Lab Root CA" || !st.Certificates[0].IsCA || len(st.Warnings) != 0 {
		t.Fatalf("status: %+v", st)
	}
	// Rotation: replace with a different CA; the old server is refused again.
	otherPEM, _ := selfSigned(t, "Other CA")
	time.Sleep(10 * time.Millisecond)
	if err := os.WriteFile(filepath.Join(dir, "lab-ca.crt"), otherPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Get(srv.URL); err == nil {
		t.Fatal("expected failure after the CA was rotated away")
	}
	// Garbage files are reported, not fatal; the system roots still work.
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("not a cert"), 0o644)
	if st := Current(); len(st.Warnings) == 0 {
		t.Fatalf("expected a warning for the non-PEM file: %+v", st)
	}
	SetSources([]string{filepath.Join(dir, "missing.crt")})
	if st := Current(); len(st.Warnings) != 1 || len(st.Sources) != 1 {
		t.Fatalf("missing source should warn: %+v", st)
	}
}
