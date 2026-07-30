// Package nvd implements a sources.Provider backed by the NVD CVE API 2.0
// (https://services.nvd.nist.gov/rest/json/cves/2.0).
package nvd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/alexereshkin/cvegochibot/internal/models"
)

// DefaultBaseURL is the NVD CVE API 2.0 endpoint.
const DefaultBaseURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

// name is the provider name used in scope configuration and as the
// Vulnerability.Source value.
const name = "nvd"

// maxLookbackWindow is the maximum date range NVD allows in a single query;
// it is also used to clamp the first-run lookback window.
const maxLookbackWindow = 120 * 24 * time.Hour

// Provider fetches CVE records modified since the last successful poll.
type Provider struct {
	baseURL        string
	apiKey         string
	resultsPerPage int
	client         *http.Client
}

// New builds an NVD provider. apiKey may be empty, in which case requests
// are made anonymously and are subject to NVD's stricter public rate limit.
func New(baseURL, apiKey string, resultsPerPage int, httpTimeout time.Duration) *Provider {
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	if resultsPerPage <= 0 || resultsPerPage > 2000 {
		resultsPerPage = 200
	}
	return &Provider{
		baseURL:        baseURL,
		apiKey:         apiKey,
		resultsPerPage: resultsPerPage,
		client:         &http.Client{Timeout: httpTimeout},
	}
}

// Name implements sources.Provider.
func (p *Provider) Name() string { return name }

// Fetch implements sources.Provider. state, when present, is the RFC3339
// timestamp of the end of the previously fetched window, used as the start
// of the next incremental window.
func (p *Provider) Fetch(ctx context.Context, state []byte) ([]models.Vulnerability, []byte, error) {
	now := time.Now().UTC()

	start := now.Add(-24 * time.Hour)
	if len(state) > 0 {
		if parsed, err := time.Parse(time.RFC3339, string(state)); err == nil {
			start = parsed
		}
	}
	if now.Sub(start) > maxLookbackWindow {
		start = now.Add(-maxLookbackWindow + time.Minute)
	}
	if !start.Before(now) {
		start = now.Add(-time.Minute)
	}

	var all []models.Vulnerability
	startIndex := 0
	for {
		page, total, err := p.fetchPage(ctx, start, now, startIndex)
		if err != nil {
			// Keep the previous cursor so the same window is retried on
			// the next poll instead of silently skipping it.
			return nil, state, err
		}
		all = append(all, page...)

		startIndex += p.resultsPerPage
		if len(page) == 0 || startIndex >= total {
			break
		}

		select {
		case <-ctx.Done():
			return nil, state, ctx.Err()
		case <-time.After(p.paginationDelay()):
		}
	}

	return all, []byte(now.Format(time.RFC3339)), nil
}

// paginationDelay throttles paginated requests to stay under NVD's rolling
// 30-second request budget: 5 requests/30s without an API key, 50 with one.
func (p *Provider) paginationDelay() time.Duration {
	if p.apiKey != "" {
		return 700 * time.Millisecond
	}
	return 6500 * time.Millisecond
}

func (p *Provider) fetchPage(ctx context.Context, start, end time.Time, startIndex int) ([]models.Vulnerability, int, error) {
	url := fmt.Sprintf("%s?lastModStartDate=%s&lastModEndDate=%s&resultsPerPage=%d&startIndex=%d",
		p.baseURL,
		start.Format("2006-01-02T15:04:05.000"),
		end.Format("2006-01-02T15:04:05.000"),
		p.resultsPerPage,
		startIndex,
	)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("nvd: building request: %w", err)
	}
	req.Header.Set("User-Agent", "cvegochibot/1.0 (+https://github.com/alexereshkin/cvegochibot)")
	req.Header.Set("Accept", "application/json")
	if p.apiKey != "" {
		req.Header.Set("apiKey", p.apiKey)
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("nvd: request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, 0, fmt.Errorf("nvd: reading response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("nvd: unexpected status %d: %s", resp.StatusCode, truncate(string(body), 300))
	}

	var payload apiResponse
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, 0, fmt.Errorf("nvd: decoding response: %w", err)
	}

	out := make([]models.Vulnerability, 0, len(payload.Vulnerabilities))
	for _, item := range payload.Vulnerabilities {
		out = append(out, item.CVE.toVulnerability())
	}
	return out, payload.TotalResults, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// --- NVD CVE API 2.0 response types ---

type apiResponse struct {
	ResultsPerPage  int    `json:"resultsPerPage"`
	StartIndex      int    `json:"startIndex"`
	TotalResults    int    `json:"totalResults"`
	Vulnerabilities []item `json:"vulnerabilities"`
}

type item struct {
	CVE cveRecord `json:"cve"`
}

type cveRecord struct {
	ID             string        `json:"id"`
	Published      string        `json:"published"`
	LastModified   string        `json:"lastModified"`
	Descriptions   []description `json:"descriptions"`
	Metrics        metrics       `json:"metrics"`
	References     []reference   `json:"references"`
	Configurations []struct {
		Nodes []struct {
			CPEMatch []cpeMatch `json:"cpeMatch"`
		} `json:"nodes"`
	} `json:"configurations"`
}

type description struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

type reference struct {
	URL string `json:"url"`
}

type cpeMatch struct {
	Criteria   string `json:"criteria"`
	Vulnerable bool   `json:"vulnerable"`
}

type metrics struct {
	CvssMetricV31 []cvssMetric `json:"cvssMetricV31"`
	CvssMetricV30 []cvssMetric `json:"cvssMetricV30"`
	CvssMetricV2  []cvssMetric `json:"cvssMetricV2"`
}

type cvssMetric struct {
	CVSSData struct {
		BaseScore float64 `json:"baseScore"`
	} `json:"cvssData"`
	BaseSeverity string `json:"baseSeverity"`
}

func (c cveRecord) toVulnerability() models.Vulnerability {
	v := models.Vulnerability{
		ID:     c.ID,
		Source: name,
		Title:  c.ID,
		URL:    "https://nvd.nist.gov/vuln/detail/" + c.ID,
		CVEID:  c.ID, // NVD's native ID is always itself a CVE ID
	}

	if t, err := time.Parse("2006-01-02T15:04:05.000", c.Published); err == nil {
		v.Published = t
	}
	if t, err := time.Parse("2006-01-02T15:04:05.000", c.LastModified); err == nil {
		v.Modified = t
	}

	v.Description = pickDescription(c.Descriptions)

	switch {
	case len(c.Metrics.CvssMetricV31) > 0:
		v.CVSSScore = c.Metrics.CvssMetricV31[0].CVSSData.BaseScore
		v.Severity = c.Metrics.CvssMetricV31[0].BaseSeverity
	case len(c.Metrics.CvssMetricV30) > 0:
		v.CVSSScore = c.Metrics.CvssMetricV30[0].CVSSData.BaseScore
		v.Severity = c.Metrics.CvssMetricV30[0].BaseSeverity
	case len(c.Metrics.CvssMetricV2) > 0:
		v.CVSSScore = c.Metrics.CvssMetricV2[0].CVSSData.BaseScore
		v.Severity = c.Metrics.CvssMetricV2[0].BaseSeverity
	}

	for _, r := range c.References {
		v.References = append(v.References, r.URL)
	}

	seen := make(map[string]struct{})
	for _, node := range c.Configurations {
		for _, n := range node.Nodes {
			for _, m := range n.CPEMatch {
				if !m.Vulnerable {
					continue
				}
				if p := vendorProduct(m.Criteria); p != "" {
					if _, ok := seen[p]; !ok {
						seen[p] = struct{}{}
						v.Products = append(v.Products, p)
					}
				}
			}
		}
	}

	return v
}

func pickDescription(descs []description) string {
	for _, d := range descs {
		if d.Lang == "en" {
			return d.Value
		}
	}
	if len(descs) > 0 {
		return descs[0].Value
	}
	return ""
}

// vendorProduct extracts "vendor product" from a CPE 2.3 formatted URI, e.g.
// "cpe:2.3:a:nginx:nginx:1.25.0:*:*:*:*:*:*:*" -> "nginx nginx".
func vendorProduct(criteria string) string {
	parts := strings.Split(criteria, ":")
	if len(parts) < 5 {
		return ""
	}
	vendor, product := parts[3], parts[4]
	vendor = strings.ReplaceAll(vendor, "_", " ")
	product = strings.ReplaceAll(product, "_", " ")
	return strings.TrimSpace(vendor + " " + product)
}
