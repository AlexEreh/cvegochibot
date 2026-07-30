// Package ghsa implements a sources.Provider backed by GitHub's global
// Security Advisories database (https://api.github.com/advisories),
// covering vulnerabilities across open-source package ecosystems (npm,
// PyPI, Go, crates.io, Maven, ...).
package ghsa

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"strings"
	"time"

	"github.com/alexereshkin/cvegochibot/internal/models"
)

// DefaultBaseURL is GitHub's global security advisories REST endpoint.
const DefaultBaseURL = "https://api.github.com/advisories"

const name = "ghsa"

// maxPages bounds how many pages a single Fetch call will follow, as a
// defensive limit against a runaway pagination chain.
const maxPages = 20

// maxPageSize bounds how much of a single page response is read.
const maxPageSize = 16 << 20 // 16MiB

// Provider fetches GitHub security advisories updated since the last poll.
type Provider struct {
	baseURL string
	// token is an optional GitHub personal access token. GHSA works
	// unauthenticated, but at a much stricter rate limit (60 req/hour vs.
	// 5000/hour), so a token is strongly recommended for anything more
	// frequent than sporadic polling.
	token  string
	client *http.Client

	// pageDelayOverride, when nonzero, replaces paginationDelay's normal
	// token-based computation. It exists purely so tests can avoid
	// waiting out the real multi-second unauthenticated backoff.
	pageDelayOverride time.Duration
}

// New builds a GHSA provider. token may be empty to poll unauthenticated.
func New(baseURL, token string, httpTimeout time.Duration) *Provider {
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	return &Provider{
		baseURL: baseURL,
		token:   token,
		client:  &http.Client{Timeout: httpTimeout},
	}
}

// Name implements sources.Provider.
func (p *Provider) Name() string { return name }

// Fetch implements sources.Provider. state, when present, is the RFC3339
// timestamp of the end of the previously fetched window, used as the start
// of the next incremental window (advisories with updated >= that time).
func (p *Provider) Fetch(ctx context.Context, state []byte) ([]models.Vulnerability, []byte, error) {
	now := time.Now().UTC()

	start := now.Add(-24 * time.Hour)
	if len(state) > 0 {
		if parsed, err := time.Parse(time.RFC3339, string(state)); err == nil {
			start = parsed
		}
	}
	if !start.Before(now) {
		start = now.Add(-time.Minute)
	}

	var all []models.Vulnerability
	url := p.firstPageURL(start)
	for page := 0; url != "" && page < maxPages; page++ {
		advisories, next, err := p.fetchPage(ctx, url)
		if err != nil {
			// Keep the previous cursor so the same window is retried on
			// the next poll instead of silently skipping it.
			return nil, state, err
		}
		for _, a := range advisories {
			if a.WithdrawnAt != "" {
				continue // don't alert on a retracted advisory
			}
			all = append(all, a.toVulnerability())
		}

		url = next
		if url == "" {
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

// paginationDelay throttles paginated requests to stay within GitHub's rate
// limit: 60 requests/hour unauthenticated, 5000/hour with a token.
func (p *Provider) paginationDelay() time.Duration {
	if p.pageDelayOverride > 0 {
		return p.pageDelayOverride
	}
	if p.token != "" {
		return 300 * time.Millisecond
	}
	return 2 * time.Second
}

func (p *Provider) firstPageURL(start time.Time) string {
	q := neturl.Values{}
	q.Set("per_page", "100")
	q.Set("sort", "updated")
	q.Set("direction", "asc")
	q.Set("updated", ">="+start.Format(time.RFC3339))
	return p.baseURL + "?" + q.Encode()
}

func (p *Provider) fetchPage(ctx context.Context, url string) ([]advisory, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, "", fmt.Errorf("ghsa: building request: %w", err)
	}
	req.Header.Set("User-Agent", "cvegochibot/1.0 (+https://github.com/alexereshkin/cvegochibot)")
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if p.token != "" {
		req.Header.Set("Authorization", "Bearer "+p.token)
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("ghsa: request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPageSize))
	if err != nil {
		return nil, "", fmt.Errorf("ghsa: reading response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("ghsa: unexpected status %d: %s", resp.StatusCode, truncate(string(body), 300))
	}

	var advisories []advisory
	if err := json.Unmarshal(body, &advisories); err != nil {
		return nil, "", fmt.Errorf("ghsa: decoding response: %w", err)
	}

	return advisories, nextPageURL(resp.Header.Get("Link")), nil
}

// nextPageURL extracts the rel="next" target from a GitHub-style Link
// response header, or "" if there is no next page.
//
//	<https://api.github.com/advisories?...>; rel="next", <...>; rel="last"
func nextPageURL(header string) string {
	for part := range strings.SplitSeq(header, ",") {
		section := strings.Split(strings.TrimSpace(part), ";")
		if len(section) < 2 {
			continue
		}
		url := strings.TrimSpace(section[0])
		url = strings.TrimPrefix(url, "<")
		url = strings.TrimSuffix(url, ">")
		for _, param := range section[1:] {
			if strings.TrimSpace(param) == `rel="next"` {
				return url
			}
		}
	}
	return ""
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// --- GHSA response shape ---

type advisory struct {
	GHSAID         string `json:"ghsa_id"`
	CVEID          string `json:"cve_id"`
	URL            string `json:"url"`
	HTMLURL        string `json:"html_url"`
	Summary        string `json:"summary"`
	Description    string `json:"description"`
	Severity       string `json:"severity"`
	PublishedAt    string `json:"published_at"`
	UpdatedAt      string `json:"updated_at"`
	WithdrawnAt    string `json:"withdrawn_at"`
	CVSSSeverities struct {
		CVSSV3 struct {
			Score float64 `json:"score"`
		} `json:"cvss_v3"`
	} `json:"cvss_severities"`
	Vulnerabilities []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
	} `json:"vulnerabilities"`
}

func (a advisory) toVulnerability() models.Vulnerability {
	v := models.Vulnerability{
		ID:          a.GHSAID,
		Source:      name,
		CVEID:       a.CVEID,
		Title:       a.Summary,
		Description: a.Description,
		Severity:    strings.ToUpper(a.Severity),
		CVSSScore:   a.CVSSSeverities.CVSSV3.Score,
		URL:         a.HTMLURL,
	}
	if v.URL == "" {
		v.URL = a.URL
	}
	if v.Title == "" {
		v.Title = a.GHSAID
	}

	seen := make(map[string]struct{})
	for _, vuln := range a.Vulnerabilities {
		p := strings.TrimSpace(vuln.Package.Ecosystem + " " + vuln.Package.Name)
		if p == "" {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		v.Products = append(v.Products, p)
	}

	if t, err := time.Parse(time.RFC3339, a.PublishedAt); err == nil {
		v.Published = t
	}
	if t, err := time.Parse(time.RFC3339, a.UpdatedAt); err == nil {
		v.Modified = t
	}

	return v
}
