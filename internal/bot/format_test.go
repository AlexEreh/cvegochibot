package bot

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/alexereshkin/cvegochibot/internal/models"
)

func TestFormatVulnerabilityEscapesHTML(t *testing.T) {
	v := models.Vulnerability{
		ID:          "CVE-2024-0001",
		Title:       "<script>alert(1)</script>",
		Description: "Contains <b>markup</b> & special chars",
		Source:      "nvd",
		Severity:    "HIGH",
		CVSSScore:   7.5,
		Published:   time.Date(2024, 1, 2, 0, 0, 0, 0, time.UTC),
		URL:         "https://example.com/cve-2024-0001",
	}

	got := formatVulnerability(models.MatchResult{Keyword: "nginx"}, v, nil)

	if strings.Contains(got, "<script>") {
		t.Error("formatVulnerability must escape HTML from untrusted vulnerability fields")
	}
	if !strings.Contains(got, "&lt;script&gt;") {
		t.Error("expected escaped title in output")
	}
	if !strings.Contains(got, "CVE-2024-0001") {
		t.Error("expected vulnerability ID in output")
	}
	if !strings.Contains(got, "2024-01-02") {
		t.Error("expected formatted published date in output")
	}
	if !strings.Contains(got, "nginx") {
		t.Error("expected matched keyword in output")
	}
}

func TestFormatVulnerabilityShowsBlockNameWhenMatchedViaBlock(t *testing.T) {
	v := models.Vulnerability{ID: "CVE-2024-0009", Source: "nvd"}
	got := formatVulnerability(models.MatchResult{Keyword: "nginx", Block: "critical-only"}, v, nil)
	if !strings.Contains(got, "critical-only") {
		t.Errorf("got = %q, want the matched block name shown", got)
	}
}

func TestFormatVulnerabilityOmitsBlockLabelForDefaultSetMatch(t *testing.T) {
	v := models.Vulnerability{ID: "CVE-2024-0009", Source: "nvd"}
	got := formatVulnerability(models.MatchResult{Keyword: "nginx"}, v, nil)
	if strings.Contains(got, "блок:") {
		t.Errorf("got = %q, want no block label for a default-set match", got)
	}
}

func TestDisplaySourceName(t *testing.T) {
	tests := []struct {
		source string
		want   string
	}{
		{"nvd", "NVD"},
		{"fstec", "БДУ ФСТЭК"},
		{"kev", "CISA KEV"},
		{"ghsa", "GHSA"},
		{"unknown-source", "UNKNOWN-SOURCE"},
	}
	for _, tt := range tests {
		t.Run(tt.source, func(t *testing.T) {
			if got := displaySourceName(tt.source); got != tt.want {
				t.Errorf("displaySourceName(%q) = %q, want %q", tt.source, got, tt.want)
			}
		})
	}
}

func TestFormatVulnerabilitySourceIsLinkedWhenURLPresent(t *testing.T) {
	v := models.Vulnerability{ID: "CVE-2024-0010", Source: "fstec", URL: "https://bdu.fstec.ru/vul/2024-00010"}
	got := formatVulnerability(models.MatchResult{Keyword: "nginx"}, v, nil)

	if !strings.Contains(got, `<a href="https://bdu.fstec.ru/vul/2024-00010"><b>БДУ ФСТЭК</b></a>`) {
		t.Errorf("got = %q, want the source name linked to the vulnerability URL", got)
	}
	// The URL must not also appear as a separate plain line — the link IS
	// the URL now, showing it twice would be redundant clutter.
	if strings.Count(got, v.URL) != 1 {
		t.Errorf("got = %q, want the URL to appear exactly once (in the source link)", got)
	}
}

func TestFormatVulnerabilitySourceIsPlainWhenNoURL(t *testing.T) {
	v := models.Vulnerability{ID: "CVE-2024-0011", Source: "nvd"}
	got := formatVulnerability(models.MatchResult{Keyword: "nginx"}, v, nil)

	if strings.Contains(got, "<a href") {
		t.Errorf("got = %q, want no link when the vulnerability has no URL", got)
	}
	if !strings.Contains(got, "<b>NVD</b>") {
		t.Errorf("got = %q, want the plain source name still shown", got)
	}
}

func TestFormatVulnerabilityOmitsEmptyFields(t *testing.T) {
	v := models.Vulnerability{ID: "CVE-2024-0002", Source: "fstec"}
	got := formatVulnerability(models.MatchResult{Keyword: "nft"}, v, nil)
	if !strings.Contains(got, "CVE-2024-0002") {
		t.Error("expected ID in output even with no other fields set")
	}
}

func TestFormatVulnerabilityRendersCrossReferences(t *testing.T) {
	v := models.Vulnerability{ID: "CVE-2024-0003", Source: "nvd", URL: "https://nvd.nist.gov/vuln/detail/CVE-2024-0003"}
	related := []models.Ref{
		{Source: "nvd", ID: "CVE-2024-0003", URL: "https://nvd.nist.gov/vuln/detail/CVE-2024-0003"}, // self, must be excluded
		{Source: "fstec", ID: "BDU:2024-00099", URL: "https://bdu.fstec.ru/vul/2024-00099"},
		{Source: "kev", ID: "CVE-2024-0003", URL: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"},
	}

	got := formatVulnerability(models.MatchResult{Keyword: "nginx"}, v, related)

	if !strings.Contains(got, "Также упоминается в:") {
		t.Error("expected a cross-reference section when related sources are present")
	}
	if !strings.Contains(got, "https://bdu.fstec.ru/vul/2024-00099") {
		t.Error("expected the FSTEC cross-reference link")
	}
	if !strings.Contains(got, "KEV") {
		t.Error("expected the KEV cross-reference source name")
	}
	// The vulnerability's own source must not be listed twice.
	if strings.Count(got, "https://nvd.nist.gov/vuln/detail/CVE-2024-0003") != 1 {
		t.Errorf("expected the nvd URL to appear exactly once (primary entry, not also in cross-references), got %d times", strings.Count(got, "https://nvd.nist.gov/vuln/detail/CVE-2024-0003"))
	}
}

func TestFormatVulnerabilityOmitsCrossReferencesWhenNoneOtherThanSelf(t *testing.T) {
	v := models.Vulnerability{ID: "CVE-2024-0004", Source: "nvd"}
	related := []models.Ref{{Source: "nvd", ID: "CVE-2024-0004"}}

	got := formatVulnerability(models.MatchResult{Keyword: "nginx"}, v, related)
	if strings.Contains(got, "Также упоминается в:") {
		t.Error("should not render a cross-reference section when the only related entry is the vulnerability's own source")
	}
}

func TestChunkDigestEntriesRespectsChunkSize(t *testing.T) {
	entries := make([]models.DigestEntry, digestChunkSize+5)
	for i := range entries {
		entries[i] = models.DigestEntry{GroupKey: fmt.Sprintf("CVE-2024-%04d", i)}
	}

	chunks := chunkDigestEntries(entries)

	if len(chunks) != 2 {
		t.Fatalf("got %d chunks, want 2", len(chunks))
	}
	if len(chunks[0]) != digestChunkSize {
		t.Errorf("first chunk has %d entries, want %d", len(chunks[0]), digestChunkSize)
	}
	if len(chunks[1]) != 5 {
		t.Errorf("second chunk has %d entries, want 5", len(chunks[1]))
	}
	if chunks[0][0].GroupKey != "CVE-2024-0000" || chunks[1][len(chunks[1])-1].GroupKey != fmt.Sprintf("CVE-2024-%04d", len(entries)-1) {
		t.Error("chunking should preserve order")
	}
}

// TestChunkDigestEntriesExactlyOneChunkSizeStaysSingleChunk is the
// boundary case TestChunkDigestEntriesRespectsChunkSize doesn't cover:
// exactly digestChunkSize entries (not one more, not one fewer) must
// produce a single full chunk, not an extra near-empty second page — an
// off-by-one in the loop's `<` vs `<=` would only show up right at this
// boundary.
func TestChunkDigestEntriesExactlyOneChunkSizeStaysSingleChunk(t *testing.T) {
	entries := make([]models.DigestEntry, digestChunkSize)
	for i := range entries {
		entries[i] = models.DigestEntry{GroupKey: fmt.Sprintf("CVE-2024-%04d", i)}
	}

	chunks := chunkDigestEntries(entries)

	if len(chunks) != 1 {
		t.Fatalf("got %d chunks for exactly %d entries, want 1", len(chunks), digestChunkSize)
	}
	if len(chunks[0]) != digestChunkSize {
		t.Errorf("chunk has %d entries, want %d", len(chunks[0]), digestChunkSize)
	}
}

func TestChunkDigestEntriesSingleChunkWhenSmall(t *testing.T) {
	entries := []models.DigestEntry{{GroupKey: "CVE-2024-0001"}}
	chunks := chunkDigestEntries(entries)
	if len(chunks) != 1 || len(chunks[0]) != 1 {
		t.Fatalf("got %v, want a single chunk with one entry", chunks)
	}
}

func TestFormatDigestShowsTotalCountAndPageIndicator(t *testing.T) {
	chunk := []models.DigestEntry{{GroupKey: "CVE-2024-0001", Title: "nginx issue", Sources: []string{"nvd"}}}

	text := formatDigest(chunk, 2, 3, 45)

	if !strings.Contains(text, "<b>45</b>") {
		t.Errorf("text = %q, want the total count (45), not the per-chunk count", text)
	}
	if !strings.Contains(text, "стр. 2 из 3") {
		t.Errorf("text = %q, want a page indicator when there's more than one chunk", text)
	}
}

func TestFormatDigestOmitsPageIndicatorForSingleChunk(t *testing.T) {
	chunk := []models.DigestEntry{{GroupKey: "CVE-2024-0001"}}
	text := formatDigest(chunk, 1, 1, 1)
	if strings.Contains(text, "стр.") {
		t.Errorf("text = %q, did not expect a page indicator for a single-chunk digest", text)
	}
}

func TestDigestLineShowsBlockWhenPresent(t *testing.T) {
	got := digestLine(models.DigestEntry{
		GroupKey: "CVE-2024-0001", Title: "nginx issue", Block: "critical-only", Keyword: "nginx", Sources: []string{"nvd"},
	})
	if !strings.Contains(got, "блок: <code>critical-only</code>") {
		t.Errorf("digestLine() = %q, want the block name shown", got)
	}
}

func TestDigestLineOmitsBlockForDefaultSetMatch(t *testing.T) {
	got := digestLine(models.DigestEntry{GroupKey: "CVE-2024-0001", Title: "nginx issue", Keyword: "nginx"})
	if strings.Contains(got, "блок:") {
		t.Errorf("digestLine() = %q, did not expect a block label for a default-set match", got)
	}
}

func TestDigestLineEscapesHTMLAndLinksWhenURLPresent(t *testing.T) {
	got := digestLine(models.DigestEntry{
		GroupKey: "CVE-2024-0001", Title: "<b>evil</b>", URL: "https://example.com/\"quote", Sources: []string{"nvd", "fstec"},
	})
	if strings.Contains(got, "<b>evil</b>") {
		t.Error("digestLine must escape HTML from untrusted title/URL fields")
	}
	if !strings.HasPrefix(got, "🔹 <a href=\"") {
		t.Errorf("expected an HTML link when URL is present, got %q", got)
	}
	if !strings.Contains(got, "NVD, БДУ ФСТЭК") {
		t.Errorf("expected human-readable sources list in output, got %q", got)
	}
}

func TestDigestLineNoLinkWhenURLMissing(t *testing.T) {
	got := digestLine(models.DigestEntry{GroupKey: "CVE-2024-0002", Title: "no url"})
	if strings.Contains(got, "<a href") {
		t.Errorf("did not expect a link when URL is empty, got %q", got)
	}
}

func TestTruncate(t *testing.T) {
	long := strings.Repeat("a", 600)
	got := truncate(long, 500)
	if len([]rune(got)) != 501 { // 500 chars + ellipsis rune
		t.Errorf("truncate() length = %d, want 501", len([]rune(got)))
	}

	short := "hello"
	if got := truncate(short, 500); got != short {
		t.Errorf("truncate() of short string = %q, want unchanged", got)
	}
}
