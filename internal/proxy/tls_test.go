package proxy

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
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func listenLocal(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

// selfSigned writes a throwaway certificate for 127.0.0.1 and returns the
// file paths and a cert pool trusting it. Nothing here is a real secret.
func selfSigned(t *testing.T) (certFile, keyFile string, pool *x509.CertPool) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mcp-guard-test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	_ = os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	kb, _ := x509.MarshalECPrivateKey(key)
	_ = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600)
	leaf, _ := x509.ParseCertificate(der)
	pool = x509.NewCertPool()
	pool.AddCert(leaf)
	return
}

func TestTLS(t *testing.T) {
	cert, key, pool := selfSigned(t)
	e := newEnv(t, envOpts{})
	addr, cancel, done := runServer(t, e, func(c *ServerConfig) { c.TLSCertFile, c.TLSKeyFile = cert, key })
	defer func() { cancel(); <-done }()

	client := func(min, max uint16) *http.Client {
		return &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: min, MaxVersion: max}}}
	}
	resp, err := client(tls.VersionTLS12, 0).Get("https://" + addr + "/healthz")
	if err != nil {
		t.Fatalf("TLS request: %v", err)
	}
	resp.Body.Close()
	if resp.TLS == nil || resp.TLS.Version < tls.VersionTLS12 {
		t.Fatalf("negotiated version %v", resp.TLS)
	}
	// the full pipeline works over TLS: authenticated tool call
	req, _ := http.NewRequest("POST", "https://"+addr+"/mcp/shared", strings.NewReader(call(1, "read_file", `{"path":"/sandbox/a"}`)))
	req.Header.Set("Authorization", "Bearer "+e.token("docs"))
	r2, err := client(tls.VersionTLS12, 0).Do(req)
	if err != nil || r2.StatusCode != 200 {
		t.Fatalf("tool call over TLS: %v %v", r2, err)
	}
	r2.Body.Close()
	// TLS 1.1 and older are refused
	if _, err := client(tls.VersionTLS10, tls.VersionTLS11).Get("https://" + addr + "/healthz"); err == nil {
		t.Fatal("TLS 1.1 handshake must fail (minimum is 1.2)")
	}
	// plain HTTP to the TLS port does not get a usable answer
	if r, err := (&http.Client{Timeout: 2 * time.Second}).Get("http://" + addr + "/healthz"); err == nil && r.StatusCode == 200 {
		t.Fatal("plain HTTP must not be served on a TLS listener")
	}
}

func TestTLSConfigValidation(t *testing.T) {
	e := newEnv(t, envOpts{})
	cert, key, _ := selfSigned(t)
	cases := map[string]ServerConfig{
		"cert only":    {TLSCertFile: cert},
		"key only":     {TLSKeyFile: key},
		"missing file": {TLSCertFile: "/nonexistent.pem", TLSKeyFile: key},
		"mismatch":     {TLSCertFile: cert, TLSKeyFile: cert},
	}
	for name, c := range cases {
		c.Guard, c.Upstream = e.guard, e.upstream.URL
		if _, err := NewServer(c); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	if _, err := NewServer(ServerConfig{Guard: e.guard, Upstream: "ftp://x"}); err == nil {
		t.Error("bad upstream scheme must be rejected")
	}
	if _, err := NewServer(ServerConfig{Guard: e.guard}); err == nil {
		t.Error("routes without any upstream must be rejected")
	}
	if _, err := NewServer(ServerConfig{}); err == nil {
		t.Error("missing guard must be rejected")
	}
}
