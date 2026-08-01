package fstec

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// russianTrustedRootCAURL is the Ministry of Digital Development's
// (Минцифры России) official distribution point for its self-signed root
// certificate, which bdu.fstec.ru's TLS chain is ultimately anchored to (as
// are many other Russian government and bank sites). It is a var, not a
// const, so tests can point it at a local fixture server.
var russianTrustedRootCAURL = "https://gu-st.ru/content/Other/doc/russian_trusted_root_ca.cer"

// russianTrustedRootCASHA256 is the expected SHA-256 fingerprint (hex, no
// separators) of the certificate at russianTrustedRootCAURL, captured
// directly from it. It is checked before the downloaded certificate is
// trusted for anything: a mismatch means either the root was legitimately
// rotated (verify out of band against the official Gosuslugi/Минцифры
// portal and update this constant) or the download was tampered with —
// either way, refuse it rather than silently trusting whatever came back.
//
// Only the root is pinned this way. The certificate that actually signs
// bdu.fstec.ru's leaf (the "Sub CA") has been reissued at least once under
// the same subject name with a different key, so pinning one static file
// for it would eventually go stale and silently stop working again; it is
// instead discovered per-connection via discoverIntermediate and validated
// by verifying its signature against this pinned root, which is the actual
// trust anchor.
var russianTrustedRootCASHA256 = "d26d2d0231b7c39f92cc738512ba54103519e4405d68b5bd703e9788ca8ecf31"

// maxTrustedCertSize bounds how much of a certificate download this file
// reads, as a defensive limit against a misbehaving or compromised server;
// real certificates here are a few KB.
const maxTrustedCertSize = 64 << 10

// aiaProbeTimeout bounds the one-off, unverified TLS probe discoverIntermediate
// makes purely to read which "CA Issuers" URL a server advertises.
const aiaProbeTimeout = 15 * time.Second

// fetchRussianTrustedRoot downloads and fingerprint-verifies the pinned
// Russian Trusted Root CA certificate.
func fetchRussianTrustedRoot(ctx context.Context, client *http.Client) (*x509.Certificate, error) {
	return fetchAndVerifyCert(ctx, client, russianTrustedRootCAURL, russianTrustedRootCASHA256)
}

// fetchAndVerifyCert downloads the certificate at url and returns it only if
// its SHA-256 fingerprint matches wantSHA256Hex.
func fetchAndVerifyCert(ctx context.Context, client *http.Client, url, wantSHA256Hex string) (*x509.Certificate, error) {
	data, err := fetchBytes(ctx, client, url)
	if err != nil {
		return nil, err
	}
	cert, err := parseCertBytes(data)
	if err != nil {
		return nil, fmt.Errorf("fstec: parsing certificate from %s: %w", url, err)
	}
	got := sha256.Sum256(cert.Raw)
	gotHex := hex.EncodeToString(got[:])
	if !strings.EqualFold(gotHex, wantSHA256Hex) {
		return nil, fmt.Errorf("fstec: certificate from %s has unexpected fingerprint %s (want %s) — refusing to trust it", url, gotHex, wantSHA256Hex)
	}
	return cert, nil
}

func fetchBytes(ctx context.Context, client *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("fstec: building request for %s: %w", url, err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fstec: downloading %s: %w", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fstec: unexpected status %d fetching %s", resp.StatusCode, url)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxTrustedCertSize))
	if err != nil {
		return nil, fmt.Errorf("fstec: reading %s: %w", url, err)
	}
	return data, nil
}

// parseCertBytes accepts either PEM or raw DER, since the two official
// mirrors observed for these certificates disagree on which they serve.
func parseCertBytes(data []byte) (*x509.Certificate, error) {
	if block, _ := pem.Decode(data); block != nil {
		return x509.ParseCertificate(block.Bytes)
	}
	return x509.ParseCertificate(data)
}

// discoverIntermediate finds the certificate that issued hostport's live
// leaf certificate.
//
// It connects once with certificate verification disabled, purely to read
// the leaf's Authority Information Access "CA Issuers" URL — this is public
// metadata identifying where to fetch the issuer, not a trust decision, so
// reading it unverified is safe. It then fetches the candidate certificate
// from that URL and independently verifies its signature against root
// before returning it: an attacker controlling hostport or the AIA URL can
// point this at arbitrary bytes, but cannot forge a certificate that
// verifies as signed by root's private key, so nothing is trusted here that
// isn't cryptographically anchored to the pinned root.
func discoverIntermediate(ctx context.Context, hostport string, root *x509.Certificate) (*x509.Certificate, error) {
	dialer := &tls.Dialer{Config: &tls.Config{
		InsecureSkipVerify: true, // #nosec G402 -- read-only probe; result is signature-verified against a pinned root below, never trusted directly
		MinVersion:         tls.VersionTLS12,
	}}
	conn, err := dialer.DialContext(ctx, "tcp", hostport)
	if err != nil {
		return nil, fmt.Errorf("fstec: probing %s for issuer info: %w", hostport, err)
	}
	defer func() { _ = conn.Close() }()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok || len(tlsConn.ConnectionState().PeerCertificates) == 0 {
		return nil, fmt.Errorf("fstec: %s presented no certificate", hostport)
	}
	leaf := tlsConn.ConnectionState().PeerCertificates[0]

	if len(leaf.IssuingCertificateURL) == 0 {
		return nil, fmt.Errorf("fstec: %s's certificate advertises no CA Issuers (AIA) URL to chase", hostport)
	}

	client := &http.Client{Timeout: aiaProbeTimeout}
	var lastErr error
	for _, issuerURL := range leaf.IssuingCertificateURL {
		data, err := fetchBytes(ctx, client, issuerURL)
		if err != nil {
			lastErr = err
			continue
		}
		cand, err := parseCertBytes(data)
		if err != nil {
			lastErr = fmt.Errorf("fstec: parsing candidate issuer from %s: %w", issuerURL, err)
			continue
		}
		if err := cand.CheckSignatureFrom(root); err != nil {
			lastErr = fmt.Errorf("fstec: candidate issuer from %s is not signed by the pinned root: %w", issuerURL, err)
			continue
		}
		return cand, nil
	}
	return nil, fmt.Errorf("fstec: could not obtain a validly-signed issuer certificate for %s: %w", hostport, lastErr)
}
