package kev

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const sampleCatalog = `{
	"title": "CISA Catalog of Known Exploited Vulnerabilities",
	"catalogVersion": "2026.07.29",
	"dateReleased": "2026-07-29T18:45:59.5809Z",
	"count": 2,
	"vulnerabilities": [
		{
			"cveID": "CVE-2026-20316",
			"vendorProject": "Cisco",
			"product": "Secure Firewall Management Center (FMC)",
			"vulnerabilityName": "Cisco Secure Firewall Management Center Use of Hard-coded Password Vulnerability",
			"dateAdded": "2026-07-29",
			"shortDescription": "Cisco Secure FMC contains a hard-coded password vulnerability.",
			"requiredAction": "Apply mitigations per vendor instructions.",
			"dueDate": "2026-08-01",
			"knownRansomwareCampaignUse": "Unknown",
			"cwes": ["CWE-259"]
		},
		{
			"cveID": "CVE-2026-11111",
			"vendorProject": "F5",
			"product": "nginx",
			"vulnerabilityName": "nginx exploited vulnerability",
			"dateAdded": "2026-07-20",
			"shortDescription": "An nginx vulnerability actively exploited in the wild.",
			"requiredAction": "Update to the patched version.",
			"dueDate": "2026-08-10",
			"knownRansomwareCampaignUse": "Known",
			"cwes": ["CWE-787"]
		}
	]
}`

func TestFetchParsesCatalog(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ua := r.Header.Get("User-Agent"); ua == "" {
			t.Error("expected a User-Agent header to be set")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(sampleCatalog))
	}))
	defer srv.Close()

	p := New(srv.URL, 10*time.Second)
	vulns, state, err := p.Fetch(context.Background(), []byte("old-state"))
	if err != nil {
		t.Fatalf("Fetch() error = %v", err)
	}
	if string(state) != "old-state" {
		t.Errorf("state = %q, want echoed back unchanged (no incremental cursor)", state)
	}
	if len(vulns) != 2 {
		t.Fatalf("got %d vulnerabilities, want 2", len(vulns))
	}

	first := vulns[0]
	if first.ID != "CVE-2026-20316" || first.CVEID != "CVE-2026-20316" {
		t.Errorf("ID/CVEID = %q/%q", first.ID, first.CVEID)
	}
	if first.Source != "kev" {
		t.Errorf("Source = %q, want kev", first.Source)
	}
	if first.URL != "https://nvd.nist.gov/vuln/detail/CVE-2026-20316" {
		t.Errorf("URL = %q", first.URL)
	}
	if len(first.Products) != 1 || first.Products[0] != "Cisco Secure Firewall Management Center (FMC)" {
		t.Errorf("Products = %v", first.Products)
	}
	if first.Published.Format("2006-01-02") != "2026-07-29" {
		t.Errorf("Published = %v", first.Published)
	}
	if !strings.Contains(first.Description, "Required action:") {
		t.Errorf("Description should include the required action, got %q", first.Description)
	}

	second := vulns[1]
	if !strings.Contains(second.Description, "ransomware") {
		t.Errorf("known-ransomware-use entry should mention ransomware, got %q", second.Description)
	}
	if len(second.Products) != 1 || second.Products[0] != "F5 nginx" {
		t.Errorf("Products = %v", second.Products)
	}
}

func TestFetchRejectsNonOKStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	p := New(srv.URL, 5*time.Second)
	if _, _, err := p.Fetch(context.Background(), nil); err == nil {
		t.Fatal("expected error on HTTP 503")
	}
}
