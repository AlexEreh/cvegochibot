package nvd

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func page(results, total, startIndex int, ids []string) apiResponse {
	items := make([]item, 0, len(ids))
	for _, id := range ids {
		items = append(items, item{CVE: cveRecord{
			ID:           id,
			Published:    "2024-01-01T00:00:00.000",
			LastModified: "2024-01-02T00:00:00.000",
			Descriptions: []description{{Lang: "en", Value: "Description of " + id}},
			Metrics: metrics{
				CvssMetricV31: []cvssMetric{{BaseSeverity: "HIGH", CVSSData: struct {
					BaseScore float64 `json:"baseScore"`
				}{BaseScore: 7.5}}},
			},
			References: []reference{{URL: "https://example.com/" + id}},
			Configurations: []struct {
				Nodes []struct {
					CPEMatch []cpeMatch `json:"cpeMatch"`
				} `json:"nodes"`
			}{
				{Nodes: []struct {
					CPEMatch []cpeMatch `json:"cpeMatch"`
				}{{CPEMatch: []cpeMatch{{Criteria: "cpe:2.3:a:nginx:nginx:1.25.0:*:*:*:*:*:*:*", Vulnerable: true}}}}},
			},
		}})
	}
	return apiResponse{ResultsPerPage: results, StartIndex: startIndex, TotalResults: total, Vulnerabilities: items}
}

func TestFetchSinglePage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("resultsPerPage"); got != "2" {
			t.Errorf("resultsPerPage = %q, want 2", got)
		}
		resp := page(2, 1, 0, []string{"CVE-2024-0001"})
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	p := New(srv.URL, "", 2, 5*time.Second)
	vulns, state, err := p.Fetch(context.Background(), nil)
	if err != nil {
		t.Fatalf("Fetch() error = %v", err)
	}
	if len(vulns) != 1 {
		t.Fatalf("got %d vulnerabilities, want 1", len(vulns))
	}
	if state == nil {
		t.Error("expected non-nil returned state")
	}

	v := vulns[0]
	if v.ID != "CVE-2024-0001" {
		t.Errorf("ID = %q", v.ID)
	}
	if v.CVEID != "CVE-2024-0001" {
		t.Errorf("CVEID = %q, want the record's own ID", v.CVEID)
	}
	if v.Source != "nvd" {
		t.Errorf("Source = %q, want nvd", v.Source)
	}
	if v.Description != "Description of CVE-2024-0001" {
		t.Errorf("Description = %q", v.Description)
	}
	if v.CVSSScore != 7.5 || v.Severity != "HIGH" {
		t.Errorf("CVSSScore/Severity = %v/%v", v.CVSSScore, v.Severity)
	}
	if len(v.Products) != 1 || v.Products[0] != "nginx nginx" {
		t.Errorf("Products = %v, want [nginx nginx]", v.Products)
	}
	if len(v.References) != 1 || v.References[0] != "https://example.com/CVE-2024-0001" {
		t.Errorf("References = %v", v.References)
	}
}

func TestFetchPaginates(t *testing.T) {
	var requests int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		startIndex := r.URL.Query().Get("startIndex")
		var resp apiResponse
		if startIndex == "0" {
			resp = page(1, 2, 0, []string{"CVE-2024-0001"})
		} else {
			resp = page(1, 2, 1, []string{"CVE-2024-0002"})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	p := New(srv.URL, "with-key", 1, 5*time.Second)
	vulns, _, err := p.Fetch(context.Background(), nil)
	if err != nil {
		t.Fatalf("Fetch() error = %v", err)
	}
	if requests != 2 {
		t.Errorf("made %d requests, want 2", requests)
	}
	if len(vulns) != 2 {
		t.Fatalf("got %d vulnerabilities, want 2", len(vulns))
	}
}

func TestFetchPropagatesErrorAndKeepsState(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	p := New(srv.URL, "", 10, 5*time.Second)
	oldState := []byte("2023-01-01T00:00:00Z")
	_, state, err := p.Fetch(context.Background(), oldState)
	if err == nil {
		t.Fatal("expected error on HTTP 500")
	}
	if string(state) != string(oldState) {
		t.Errorf("state = %q, want unchanged %q", state, oldState)
	}
}

func TestVendorProduct(t *testing.T) {
	tests := []struct {
		criteria string
		want     string
	}{
		{"cpe:2.3:a:nginx:nginx:1.25.0:*:*:*:*:*:*:*", "nginx nginx"},
		{"cpe:2.3:a:f5:big-ip_local_traffic_manager:*:*:*:*:*:*:*:*", "f5 big-ip local traffic manager"},
		{"not-a-cpe", ""},
	}
	for _, tt := range tests {
		if got := vendorProduct(tt.criteria); got != tt.want {
			t.Errorf("vendorProduct(%q) = %q, want %q", tt.criteria, got, tt.want)
		}
	}
}
