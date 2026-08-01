// Package fstec implements a sources.Provider backed by the FSTEC BDU
// (Банк данных угроз безопасности информации, bdu.fstec.ru) full XML export.
//
// FSTEC BDU does not offer an incremental REST API: the only reliable,
// documented access point is a full database dump refreshed roughly daily.
// Every Fetch therefore downloads and parses the entire dump; deduplication
// against previously delivered records is left to the caller.
package fstec

import (
	"archive/zip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/alexereshkin/cvegochibot/internal/models"
)

// DefaultExportURL is the official FSTEC BDU full-database XML export.
const DefaultExportURL = "https://bdu.fstec.ru/files/documents/vulxml.zip"

const name = "fstec"

// maxDownloadSize bounds how much of the export response is read, as a
// defensive limit against a misbehaving or compromised server; the real
// export is roughly 30MB compressed.
const maxDownloadSize = 512 << 20 // 512MiB

// maxDecompressedSize bounds how many decompressed XML bytes parseZip will
// read from the zip entry. maxDownloadSize only limits the compressed
// download; DEFLATE can reach compression ratios over 1000:1, so without
// this a compromised server could serve a small compressed payload that
// decompresses into hundreds of GB and exhausts memory/CPU. The real
// export decompresses to roughly 600MB; this leaves generous headroom for
// growth while still bounding the worst case.
const maxDecompressedSize = 2 << 30 // 2GiB

// maxRecords bounds how many <vul> elements parseZip will accept, as a
// second line of defense independent of byte size (many tiny elements
// could otherwise exhaust memory without approaching maxDecompressedSize).
// The real export currently has under 100,000 records.
const maxRecords = 500_000

// bduDateLayout is the DD.MM.YYYY date format used throughout the BDU
// export.
const bduDateLayout = "02.01.2006"

// browserUserAgent identifies the client as an ordinary browser. bdu.fstec.ru
// serves the export behind an edge WAF that rejects generic HTTP-library
// user agents with 403 even though the endpoint itself requires no
// authentication and robots.txt does not restrict it.
const browserUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"

// Provider fetches the full FSTEC BDU vulnerability database on every call.
type Provider struct {
	exportURL      string
	client         *http.Client
	transport      *http.Transport
	fetchTrustedCA bool

	// caMu guards the one-time (per process) attempt to fetch and pin the
	// Russian Trusted CA chain. Fetch is only ever invoked sequentially for
	// a given Provider (the scanner polls one source at a time on its own
	// ticker), so this exists to make repeat Fetch calls idempotent rather
	// than to guard against concurrent access.
	caMu      sync.Mutex
	caFetched bool
	basePool  *x509.CertPool
}

// New builds an FSTEC BDU provider.
//
// bdu.fstec.ru's TLS certificate chains to a Russian national root CA that
// is absent from most default trust stores. Two independent, combinable
// ways to supply it:
//
//   - extraCACertPath points to an operator-supplied PEM file containing
//     the CA certificate(s) — for deployments that can't or don't want to
//     make outbound requests to Russian government infrastructure at
//     runtime.
//   - fetchTrustedCA, when true, downloads and pins the official root CA
//     from the Ministry of Digital Development's distribution point by
//     fingerprint, then discovers and cryptographically verifies the
//     specific intermediate certificate currently signing exportURL's TLS
//     chain (see discoverIntermediate) — self-healing across the
//     intermediate being reissued, unlike pinning one static file for it.
//
// When neither is set, only the system trust store is used and requests
// will fail if it does not already carry the relevant root.
func New(exportURL string, downloadTimeout time.Duration, extraCACertPath string, fetchTrustedCA bool) (*Provider, error) {
	if exportURL == "" {
		exportURL = DefaultExportURL
	}

	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if extraCACertPath != "" {
		pemBytes, err := os.ReadFile(extraCACertPath) // #nosec G304 -- path is bot-operator config, not attacker-controlled input
		if err != nil {
			return nil, fmt.Errorf("fstec: reading extra CA cert %s: %w", extraCACertPath, err)
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("fstec: no PEM certificates found in %s", extraCACertPath)
		}
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}

	return &Provider{
		exportURL:      exportURL,
		client:         &http.Client{Timeout: downloadTimeout, Transport: transport},
		transport:      transport,
		fetchTrustedCA: fetchTrustedCA,
		basePool:       pool,
	}, nil
}

// Name implements sources.Provider.
func (p *Provider) Name() string { return name }

// Fetch implements sources.Provider. state is unused (FSTEC BDU offers no
// incremental filtering) and is echoed back unchanged.
func (p *Provider) Fetch(ctx context.Context, state []byte) ([]models.Vulnerability, []byte, error) {
	var caErr error
	if p.fetchTrustedCA {
		caErr = p.ensureTrustedCA(ctx)
	}

	path, err := p.download(ctx)
	if err != nil {
		if caErr != nil {
			err = fmt.Errorf("%w (auto-fetching Russian Trusted CA also failed: %w)", err, caErr)
		}
		return nil, state, err
	}
	defer func() { _ = os.Remove(path) }()

	vulns, err := parseZip(path)
	if err != nil {
		return nil, state, err
	}
	return vulns, state, nil
}

// ensureTrustedCA pins the Russian Trusted Root CA and the intermediate
// currently signing p.exportURL's TLS chain into the provider's trust pool,
// the first time it's called successfully; later calls are no-ops. Failures
// are not cached, so a transient failure (e.g. a blip reaching the
// Минцифры distribution point) is retried on the next poll instead of
// permanently giving up for the process lifetime.
func (p *Provider) ensureTrustedCA(ctx context.Context) error {
	p.caMu.Lock()
	defer p.caMu.Unlock()
	if p.caFetched {
		return nil
	}

	client := &http.Client{Timeout: aiaProbeTimeout}
	root, err := fetchRussianTrustedRoot(ctx, client)
	if err != nil {
		return fmt.Errorf("fetching Russian Trusted Root CA: %w", err)
	}

	host, err := hostport(p.exportURL)
	if err != nil {
		return err
	}
	intermediate, err := discoverIntermediate(ctx, host, root)
	if err != nil {
		return fmt.Errorf("discovering issuing certificate for %s: %w", host, err)
	}

	pool := p.basePool.Clone()
	pool.AddCert(root)
	pool.AddCert(intermediate)
	p.transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	p.caFetched = true
	return nil
}

// hostport extracts "host:443" (or the URL's explicit port) from rawURL, so
// discoverIntermediate probes the same host Fetch actually downloads from.
func hostport(rawURL string) (string, error) {
	u, err := neturl.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("fstec: parsing export URL %s: %w", rawURL, err)
	}
	if u.Port() != "" {
		return u.Host, nil
	}
	return u.Hostname() + ":443", nil
}

func (p *Provider) download(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.exportURL, nil)
	if err != nil {
		return "", fmt.Errorf("fstec: building request: %w", err)
	}
	req.Header.Set("User-Agent", browserUserAgent)
	req.Header.Set("Accept", "application/zip, application/octet-stream, */*")

	resp, err := p.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("fstec: request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("fstec: unexpected status %d", resp.StatusCode)
	}

	tmp, err := os.CreateTemp("", "fstec-bdu-*.zip")
	if err != nil {
		return "", fmt.Errorf("fstec: creating temp file: %w", err)
	}
	defer func() { _ = tmp.Close() }()

	if _, err := io.Copy(tmp, io.LimitReader(resp.Body, maxDownloadSize)); err != nil {
		_ = os.Remove(tmp.Name())
		return "", fmt.Errorf("fstec: saving download: %w", err)
	}

	return tmp.Name(), nil
}

// parseZip streams the vulnerability list out of the downloaded export
// without holding the fully decompressed XML (several hundred MB) in
// memory at once.
func parseZip(path string) ([]models.Vulnerability, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, fmt.Errorf("fstec: opening export archive: %w", err)
	}
	defer func() { _ = zr.Close() }()

	var xmlFile *zip.File
	for _, f := range zr.File {
		if strings.HasSuffix(strings.ToLower(f.Name), ".xml") {
			xmlFile = f
			break
		}
	}
	if xmlFile == nil {
		return nil, fmt.Errorf("fstec: no .xml entry found in export archive")
	}

	rc, err := xmlFile.Open()
	if err != nil {
		return nil, fmt.Errorf("fstec: opening export entry %s: %w", xmlFile.Name, err)
	}
	defer func() { _ = rc.Close() }()

	var out []models.Vulnerability
	decoder := xml.NewDecoder(newLimitedReader(rc, maxDecompressedSize))
	for {
		tok, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("fstec: parsing export XML: %w", err)
		}

		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "vul" {
			continue
		}

		var record bduVul
		if err := decoder.DecodeElement(&record, &se); err != nil {
			return nil, fmt.Errorf("fstec: decoding vulnerability record: %w", err)
		}
		if len(out) >= maxRecords {
			return nil, fmt.Errorf("fstec: export exceeds %d vulnerability records, aborting", maxRecords)
		}
		out = append(out, record.toVulnerability())
	}

	return out, nil
}

// --- FSTEC BDU export XML shape ---

type bduVul struct {
	Identifier         string `xml:"identifier"`
	Name               string `xml:"name"`
	Description        string `xml:"description"`
	VulnerableSoftware struct {
		Soft []struct {
			Name   string `xml:"name"`
			Vendor string `xml:"vendor"`
		} `xml:"soft"`
	} `xml:"vulnerable_software"`
	PublicationDate string `xml:"publication_date"`
	LastUpdDate     string `xml:"last_upd_date"`
	CVSS            struct {
		Vector struct {
			Score string `xml:"score,attr"`
		} `xml:"vector"`
	} `xml:"cvss"`
	CVSS3 struct {
		Vector struct {
			Score string `xml:"score,attr"`
		} `xml:"vector"`
	} `xml:"cvss3"`
	Severity    string `xml:"severity"`
	Identifiers struct {
		Identifier []struct {
			Type  string `xml:"type,attr"`
			Link  string `xml:"link,attr"`
			Value string `xml:",chardata"`
		} `xml:"identifier"`
	} `xml:"identifiers"`
}

func (b bduVul) toVulnerability() models.Vulnerability {
	v := models.Vulnerability{
		ID:          b.Identifier,
		Source:      name,
		Title:       b.Name,
		Description: b.Description,
		Severity:    b.Severity,
		URL:         "https://bdu.fstec.ru/vul/" + strings.TrimPrefix(b.Identifier, "BDU:"),
	}

	if t, err := time.Parse(bduDateLayout, b.PublicationDate); err == nil {
		v.Published = t
	}
	if t, err := time.Parse(bduDateLayout, b.LastUpdDate); err == nil {
		v.Modified = t
	} else {
		v.Modified = v.Published
	}

	if score, err := strconv.ParseFloat(strings.TrimSpace(b.CVSS3.Vector.Score), 64); err == nil && score > 0 {
		v.CVSSScore = score
	} else if score, err := strconv.ParseFloat(strings.TrimSpace(b.CVSS.Vector.Score), 64); err == nil {
		v.CVSSScore = score
	}

	for _, s := range b.VulnerableSoftware.Soft {
		p := strings.TrimSpace(s.Vendor + " " + s.Name)
		if p != "" {
			v.Products = append(v.Products, p)
		}
	}

	for _, id := range b.Identifiers.Identifier {
		if strings.EqualFold(id.Type, "CVE") && id.Value != "" && v.CVEID == "" {
			v.CVEID = strings.TrimSpace(id.Value)
		}
		switch {
		case id.Link != "":
			v.References = append(v.References, id.Link)
		case id.Value != "":
			v.References = append(v.References, id.Value)
		}
	}

	return v
}

// errDecompressedTooLarge is returned by limitedReader once its byte budget
// is exhausted, so callers can distinguish "hit the cap" from an ordinary
// truncated-XML parse error.
var errDecompressedTooLarge = errors.New("fstec: decompressed export exceeds size limit")

// limitedReader wraps r, failing with errDecompressedTooLarge instead of
// silently truncating once limit bytes have been read. Unlike io.LimitReader
// (which just returns io.EOF at the cap, indistinguishable from a normal
// end of stream), this makes an oversized decompressed payload a clearly
// diagnosable error rather than a confusing XML-parse failure.
type limitedReader struct {
	r         io.Reader
	remaining int64
}

func newLimitedReader(r io.Reader, limit int64) *limitedReader {
	return &limitedReader{r: r, remaining: limit}
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.remaining <= 0 {
		return 0, errDecompressedTooLarge
	}
	if int64(len(p)) > l.remaining {
		p = p[:l.remaining]
	}
	n, err := l.r.Read(p)
	l.remaining -= int64(n)
	return n, err
}
