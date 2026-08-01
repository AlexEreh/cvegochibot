package fstec

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

const sampleXML = `<?xml version="1.0" encoding="UTF-8"?>
<vulnerabilities>
<vul>
<identifier>BDU:2026-10671</identifier>
<name>Уязвимость компонента Client Bundle</name>
<description>Уязвимость позволяет нарушителю выполнить произвольный код.</description>
<vulnerable_software><soft><name>WebCenter Enterprise Capture</name><vendor>Oracle Corp.</vendor></soft></vulnerable_software>
<publication_date>29.07.2026</publication_date>
<last_upd_date>29.07.2026</last_upd_date>
<cvss><vector score="10">AV:N/AC:L/Au:N/C:C/I:C/A:C</vector></cvss>
<cvss3><vector score="9.8">AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H</vector></cvss3>
<severity>Критический уровень опасности</severity>
<identifiers><identifier type="CVE" link="https://nvd.nist.gov/vuln/detail/CVE-2026-60446">CVE-2026-60446</identifier></identifiers>
</vul>
<vul>
<identifier>BDU:2026-10672</identifier>
<name>Уязвимость nginx</name>
<description>Уязвимость nginx позволяет вызвать отказ в обслуживании.</description>
<vulnerable_software><soft><name>nginx</name><vendor>F5, Inc.</vendor></soft></vulnerable_software>
<publication_date>28.07.2026</publication_date>
<last_upd_date>28.07.2026</last_upd_date>
<cvss3><vector score="7.5">AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H</vector></cvss3>
<severity>Высокий уровень опасности</severity>
</vul>
</vulnerabilities>`

func buildTestZip(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	f, err := zw.Create("export/vulxml.xml")
	if err != nil {
		t.Fatalf("creating zip entry: %v", err)
	}
	if _, err := f.Write([]byte(sampleXML)); err != nil {
		t.Fatalf("writing zip entry: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("closing zip writer: %v", err)
	}
	return buf.Bytes()
}

func TestFetchParsesExport(t *testing.T) {
	zipBytes := buildTestZip(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ua := r.Header.Get("User-Agent"); ua == "" {
			t.Error("expected a User-Agent header to be set")
		}
		w.Header().Set("Content-Type", "application/zip")
		_, _ = w.Write(zipBytes)
	}))
	defer srv.Close()

	p, err := New(srv.URL, 10*time.Second, "", false)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	vulns, _, err := p.Fetch(context.Background(), nil)
	if err != nil {
		t.Fatalf("Fetch() error = %v", err)
	}
	if len(vulns) != 2 {
		t.Fatalf("got %d vulnerabilities, want 2", len(vulns))
	}

	first := vulns[0]
	if first.ID != "BDU:2026-10671" {
		t.Errorf("ID = %q", first.ID)
	}
	if first.Source != "fstec" {
		t.Errorf("Source = %q, want fstec", first.Source)
	}
	if first.CVSSScore != 9.8 {
		t.Errorf("CVSSScore = %v, want 9.8 (cvss3 preferred over cvss)", first.CVSSScore)
	}
	if first.Published.Format("2006-01-02") != "2026-07-29" {
		t.Errorf("Published = %v", first.Published)
	}
	if len(first.Products) != 1 || first.Products[0] != "Oracle Corp. WebCenter Enterprise Capture" {
		t.Errorf("Products = %v", first.Products)
	}
	if len(first.References) != 1 || first.References[0] != "https://nvd.nist.gov/vuln/detail/CVE-2026-60446" {
		t.Errorf("References = %v", first.References)
	}
	if first.CVEID != "CVE-2026-60446" {
		t.Errorf("CVEID = %q, want cross-referenced CVE-2026-60446", first.CVEID)
	}
	if first.URL != "https://bdu.fstec.ru/vul/2026-10671" {
		t.Errorf("URL = %q", first.URL)
	}

	second := vulns[1]
	if second.CVSSScore != 7.5 {
		t.Errorf("second CVSSScore = %v, want 7.5", second.CVSSScore)
	}
	if second.CVEID != "" {
		t.Errorf("second CVEID = %q, want empty (no CVE cross-reference in the sample)", second.CVEID)
	}
}

func TestFetchRejectsNonOKStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	p, err := New(srv.URL, 5*time.Second, "", false)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if _, _, err := p.Fetch(context.Background(), nil); err == nil {
		t.Fatal("expected error on HTTP 403")
	}
}

func TestNewRejectsMissingCACertFile(t *testing.T) {
	if _, err := New("https://example.com/export.zip", time.Second, "/nonexistent/ca.pem", false); err == nil {
		t.Fatal("expected error when extra CA cert file does not exist")
	}
}

// TestLimitedReaderCapsDecompressedSize guards against a decompression-bomb
// regression: parseZip feeds the zip entry's decompressing reader through
// limitedReader precisely so a small compressed payload can't expand into
// an unbounded read. maxDownloadSize alone only bounds the compressed
// bytes on the wire, not the decompression ratio.
func TestLimitedReaderCapsDecompressedSize(t *testing.T) {
	data := bytes.Repeat([]byte("a"), 100)
	lr := newLimitedReader(bytes.NewReader(data), 10)

	buf := make([]byte, 4)
	var total int
	var gotErr error
	for {
		n, err := lr.Read(buf)
		total += n
		if err != nil {
			gotErr = err
			break
		}
	}

	if total > 10 {
		t.Errorf("read %d bytes, want at most the 10-byte limit", total)
	}
	if !errors.Is(gotErr, errDecompressedTooLarge) {
		t.Errorf("final error = %v, want errDecompressedTooLarge", gotErr)
	}
}

func TestLimitedReaderAllowsReadsWithinLimit(t *testing.T) {
	data := []byte("hello")
	lr := newLimitedReader(bytes.NewReader(data), 100)

	got, err := io.ReadAll(lr)
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}
	if string(got) != "hello" {
		t.Errorf("ReadAll() = %q, want %q", got, "hello")
	}
}
