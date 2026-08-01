package fstec

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// generateTestCert builds a self-signed or issuer-signed certificate for
// test fixtures. issuer/issuerKey are nil to self-sign (for a root).
func generateTestCert(t *testing.T, cn string, isCA bool, issuer *x509.Certificate, issuerKey *ecdsa.PrivateKey, aiaURLs []string) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatalf("generating serial: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		IssuingCertificateURL: aiaURLs,
	}

	parent, parentKey := tmpl, key
	if issuer != nil {
		parent, parentKey = issuer, issuerKey
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatalf("creating certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parsing generated certificate: %v", err)
	}
	return key, cert
}

func fingerprintHex(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

func TestFetchAndVerifyCertAcceptsMatchingFingerprint(t *testing.T) {
	_, cert := generateTestCert(t, "Test Root", true, nil, nil, nil)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(cert.Raw)
	}))
	defer srv.Close()

	got, err := fetchAndVerifyCert(context.Background(), srv.Client(), srv.URL, fingerprintHex(cert))
	if err != nil {
		t.Fatalf("fetchAndVerifyCert() error = %v", err)
	}
	if got.SerialNumber.Cmp(cert.SerialNumber) != 0 {
		t.Errorf("got serial %v, want %v", got.SerialNumber, cert.SerialNumber)
	}
}

func TestFetchAndVerifyCertRejectsFingerprintMismatch(t *testing.T) {
	_, cert := generateTestCert(t, "Test Root", true, nil, nil, nil)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(cert.Raw)
	}))
	defer srv.Close()

	wrongFingerprint := "0000000000000000000000000000000000000000000000000000000000000000"
	_, err := fetchAndVerifyCert(context.Background(), srv.Client(), srv.URL, wrongFingerprint)
	if err == nil {
		t.Fatal("fetchAndVerifyCert() expected error on fingerprint mismatch, got nil")
	}
}

// tlsLeafServer starts a bare TLS listener presenting leafCert/leafKey (not
// an http.Server — discoverIntermediate only needs the handshake), and
// drives the server side of one handshake per accepted connection so the
// unverified client probe in discoverIntermediate completes.
func tlsLeafServer(t *testing.T, leafKey *ecdsa.PrivateKey, leafCert *x509.Certificate) string {
	t.Helper()

	tlsCert := tls.Certificate{Certificate: [][]byte{leafCert.Raw}, PrivateKey: leafKey}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{tlsCert}})
	if err != nil {
		t.Fatalf("starting test TLS listener: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.HandshakeContext(context.Background())
				}
			}()
		}
	}()

	return ln.Addr().String()
}

// testChain builds a realistic 3-level fixture matching the real-world
// shape this package deals with: a self-signed root, an intermediate
// signed by that root (served from aiaSrv, mirroring bdu.fstec.ru's AIA
// "CA Issuers" URL), and a leaf signed by the intermediate whose AIA points
// at aiaSrv. The TLS server presents only the leaf, never the
// intermediate — exactly the "incomplete chain" behavior that makes
// AIA-chasing necessary here in the first place.
type testChain struct {
	rootKey          *ecdsa.PrivateKey
	rootCert         *x509.Certificate
	intermediateKey  *ecdsa.PrivateKey
	intermediateCert *x509.Certificate
	leafKey          *ecdsa.PrivateKey
	leafCert         *x509.Certificate
	aiaSrv           *httptest.Server
	leafAddr         string
}

func newTestChain(t *testing.T) *testChain {
	t.Helper()

	rootKey, rootCert := generateTestCert(t, "Test Root", true, nil, nil, nil)
	intermediateKey, intermediateCert := generateTestCert(t, "Test Intermediate", true, rootCert, rootKey, nil)

	aiaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(intermediateCert.Raw)
	}))
	t.Cleanup(aiaSrv.Close)

	leafKey, leafCert := generateTestCert(t, "leaf.example", false, intermediateCert, intermediateKey, []string{aiaSrv.URL})
	leafAddr := tlsLeafServer(t, leafKey, leafCert)

	return &testChain{
		rootKey: rootKey, rootCert: rootCert,
		intermediateKey: intermediateKey, intermediateCert: intermediateCert,
		leafKey: leafKey, leafCert: leafCert,
		aiaSrv: aiaSrv, leafAddr: leafAddr,
	}
}

func TestDiscoverIntermediateFindsValidIssuer(t *testing.T) {
	c := newTestChain(t)

	got, err := discoverIntermediate(context.Background(), c.leafAddr, c.rootCert)
	if err != nil {
		t.Fatalf("discoverIntermediate() error = %v", err)
	}
	if got.SerialNumber.Cmp(c.intermediateCert.SerialNumber) != 0 {
		t.Errorf("got serial %v, want intermediate's serial %v", got.SerialNumber, c.intermediateCert.SerialNumber)
	}

	// The discovered intermediate should complete the chain the server
	// alone doesn't provide.
	roots := x509.NewCertPool()
	roots.AddCert(c.rootCert)
	intermediates := x509.NewCertPool()
	intermediates.AddCert(got)
	if _, err := c.leafCert.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		t.Errorf("leafCert.Verify() with discovered intermediate = %v, want success", err)
	}
}

func TestDiscoverIntermediateRejectsCandidateNotSignedByRoot(t *testing.T) {
	rootKey, rootCert := generateTestCert(t, "Test Root", true, nil, nil, nil)
	// An unrelated CA, not signed by rootCert, masquerading at the AIA URL.
	_, impostorCert := generateTestCert(t, "Impostor CA", true, nil, nil, nil)

	aiaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(impostorCert.Raw)
	}))
	defer aiaSrv.Close()

	leafKey, leafCert := generateTestCert(t, "leaf.example", false, rootCert, rootKey, []string{aiaSrv.URL})
	addr := tlsLeafServer(t, leafKey, leafCert)

	if _, err := discoverIntermediate(context.Background(), addr, rootCert); err == nil {
		t.Fatal("discoverIntermediate() expected error for a candidate not signed by root, got nil")
	}
}

func TestDiscoverIntermediateRejectsNoAIAURL(t *testing.T) {
	rootKey, rootCert := generateTestCert(t, "Test Root", true, nil, nil, nil)
	leafKey, leafCert := generateTestCert(t, "leaf.example", false, rootCert, rootKey, nil)
	addr := tlsLeafServer(t, leafKey, leafCert)

	if _, err := discoverIntermediate(context.Background(), addr, rootCert); err == nil {
		t.Fatal("discoverIntermediate() expected error when the leaf has no AIA URL, got nil")
	}
}

func TestHostport(t *testing.T) {
	tests := []struct {
		name    string
		rawURL  string
		want    string
		wantErr bool
	}{
		{"no explicit port defaults to 443", "https://bdu.fstec.ru/files/documents/vulxml.zip", "bdu.fstec.ru:443", false},
		{"explicit port preserved", "https://example.com:8443/export.zip", "example.com:8443", false},
		{"invalid URL", "://not a url", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := hostport(tt.rawURL)
			if (err != nil) != tt.wantErr {
				t.Fatalf("hostport() error = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil && got != tt.want {
				t.Errorf("hostport() = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestEnsureTrustedCAEndToEnd exercises Provider.ensureTrustedCA through
// New()/Fetch() with the real network calls redirected to local fixtures:
// russianTrustedRootCAURL is temporarily pointed at a test server serving a
// generated root, and the "export host" is a local TLS listener presenting
// only a leaf certificate (no chain) signed by a separate intermediate
// that's discoverable via AIA — the full pin-root -> discover-intermediate
// -> build-trust-pool chain, not just its pieces.
func TestEnsureTrustedCAEndToEnd(t *testing.T) {
	c := newTestChain(t)

	rootSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(c.rootCert.Raw)
	}))
	defer rootSrv.Close()

	origURL, origSHA := russianTrustedRootCAURL, russianTrustedRootCASHA256
	russianTrustedRootCAURL = rootSrv.URL
	russianTrustedRootCASHA256 = fingerprintHex(c.rootCert)
	t.Cleanup(func() {
		russianTrustedRootCAURL, russianTrustedRootCASHA256 = origURL, origSHA
	})

	p, err := New("https://"+c.leafAddr+"/export.zip", 5*time.Second, "", true)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	if err := p.ensureTrustedCA(context.Background()); err != nil {
		t.Fatalf("ensureTrustedCA() error = %v", err)
	}
	if !p.caFetched {
		t.Error("caFetched = false after a successful ensureTrustedCA()")
	}

	pool := p.transport.TLSClientConfig.RootCAs
	if pool == nil {
		t.Fatal("transport.TLSClientConfig.RootCAs is nil after ensureTrustedCA()")
	}
	// The pool now holds both the pinned root and the AIA-discovered
	// intermediate; Verify with no separate Intermediates arg should
	// succeed purely from Roots, exactly like Go's TLS client does when
	// handed transport.TLSClientConfig.RootCAs.
	if _, err := c.leafCert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		t.Errorf("leafCert.Verify() against the built pool = %v, want success", err)
	}

	// A second call must not re-fetch (idempotent): break the fixture and
	// confirm ensureTrustedCA still reports success from the cached state.
	rootSrv.Close()
	if err := p.ensureTrustedCA(context.Background()); err != nil {
		t.Errorf("ensureTrustedCA() second call error = %v, want nil (should be cached)", err)
	}
}
