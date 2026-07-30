// Package kev implements a sources.Provider backed by CISA's Known
// Exploited Vulnerabilities (KEV) catalog — CVEs confirmed to be actively
// exploited in the wild, which CISA requires US federal agencies to
// remediate by a given due date.
//
// The catalog has no incremental API: every Fetch downloads the full,
// currently-small (a few MB) JSON file and returns every entry;
// deduplication against previously delivered records is left to the
// caller.
package kev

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

// DefaultFeedURL is CISA's official KEV catalog JSON feed.
const DefaultFeedURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

const name = "kev"

// maxCatalogSize bounds how much of the feed response is read, as a
// defensive limit against a misbehaving or compromised server; the real
// catalog is roughly 1-2MB as of 2026.
const maxCatalogSize = 64 << 20 // 64MiB

// kevDateLayout is the YYYY-MM-DD date format used throughout the catalog.
const kevDateLayout = "2006-01-02"

// Provider fetches the full CISA KEV catalog on every call.
type Provider struct {
	feedURL string
	client  *http.Client
}

// New builds a KEV provider.
func New(feedURL string, httpTimeout time.Duration) *Provider {
	if feedURL == "" {
		feedURL = DefaultFeedURL
	}
	return &Provider{
		feedURL: feedURL,
		client:  &http.Client{Timeout: httpTimeout},
	}
}

// Name implements sources.Provider.
func (p *Provider) Name() string { return name }

// Fetch implements sources.Provider. state is unused (the catalog offers no
// incremental filtering) and is echoed back unchanged.
func (p *Provider) Fetch(ctx context.Context, state []byte) ([]models.Vulnerability, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.feedURL, nil)
	if err != nil {
		return nil, state, fmt.Errorf("kev: building request: %w", err)
	}
	req.Header.Set("User-Agent", "cvegochibot/1.0 (+https://github.com/alexereshkin/cvegochibot)")
	req.Header.Set("Accept", "application/json")

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, state, fmt.Errorf("kev: request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, state, fmt.Errorf("kev: unexpected status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCatalogSize))
	if err != nil {
		return nil, state, fmt.Errorf("kev: reading response: %w", err)
	}

	var cat catalog
	if err := json.Unmarshal(body, &cat); err != nil {
		return nil, state, fmt.Errorf("kev: decoding response: %w", err)
	}

	out := make([]models.Vulnerability, 0, len(cat.Vulnerabilities))
	for _, e := range cat.Vulnerabilities {
		out = append(out, e.toVulnerability())
	}
	return out, state, nil
}

// --- CISA KEV catalog JSON shape ---

type catalog struct {
	Vulnerabilities []kevEntry `json:"vulnerabilities"`
}

type kevEntry struct {
	CVEID                      string   `json:"cveID"`
	VendorProject              string   `json:"vendorProject"`
	Product                    string   `json:"product"`
	VulnerabilityName          string   `json:"vulnerabilityName"`
	DateAdded                  string   `json:"dateAdded"`
	ShortDescription           string   `json:"shortDescription"`
	RequiredAction             string   `json:"requiredAction"`
	DueDate                    string   `json:"dueDate"`
	KnownRansomwareCampaignUse string   `json:"knownRansomwareCampaignUse"`
	CWEs                       []string `json:"cwes"`
}

func (e kevEntry) toVulnerability() models.Vulnerability {
	var desc strings.Builder
	desc.WriteString(e.ShortDescription)
	if e.RequiredAction != "" {
		fmt.Fprintf(&desc, "\n\nRequired action: %s", e.RequiredAction)
	}
	if e.DueDate != "" {
		fmt.Fprintf(&desc, "\nDue date: %s", e.DueDate)
	}
	if strings.EqualFold(e.KnownRansomwareCampaignUse, "Known") {
		desc.WriteString("\nKnown to be used in ransomware campaigns.")
	}

	v := models.Vulnerability{
		ID:          e.CVEID,
		Source:      name,
		CVEID:       e.CVEID,
		Title:       e.VulnerabilityName,
		Description: desc.String(),
		URL:         "https://nvd.nist.gov/vuln/detail/" + e.CVEID,
	}

	if p := strings.TrimSpace(e.VendorProject + " " + e.Product); p != "" {
		v.Products = []string{p}
	}

	// The catalog only publishes a single "date added" per entry, not a
	// separate first-seen/last-modified pair, so use it for both.
	if t, err := time.Parse(kevDateLayout, e.DateAdded); err == nil {
		v.Published = t
		v.Modified = t
	}

	return v
}
