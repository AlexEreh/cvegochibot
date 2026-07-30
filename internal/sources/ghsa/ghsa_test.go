package ghsa

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func advisoryJSON(ghsaID, cveID, summary string, withdrawn bool) string {
	withdrawnAt := ""
	if withdrawn {
		withdrawnAt = `"2026-01-01T00:00:00Z"`
	} else {
		withdrawnAt = "null"
	}
	return fmt.Sprintf(`{
		"ghsa_id": %q,
		"cve_id": %q,
		"html_url": "https://github.com/advisories/%s",
		"summary": %q,
		"description": "Full description here.",
		"severity": "high",
		"published_at": "2026-07-01T00:00:00Z",
		"updated_at": "2026-07-02T00:00:00Z",
		"withdrawn_at": %s,
		"cvss_severities": {"cvss_v3": {"score": 8.1}},
		"vulnerabilities": [{"package": {"ecosystem": "npm", "name": "example-pkg"}}]
	}`, ghsaID, cveID, ghsaID, summary, withdrawnAt)
}

func TestFetchSinglePage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("updated"); got == "" {
			t.Error("expected an 'updated' query filter")
		}
		if ua := r.Header.Get("User-Agent"); ua == "" {
			t.Error("expected a User-Agent header")
		}
		if v := r.Header.Get("X-GitHub-Api-Version"); v == "" {
			t.Error("expected an X-GitHub-Api-Version header")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, "[%s]", advisoryJSON("GHSA-aaaa-bbbb-cccc", "CVE-2026-0001", "nginx issue", false))
	}))
	defer srv.Close()

	p := New(srv.URL, "", 5*time.Second)
	vulns, state, err := p.Fetch(context.Background(), nil)
	if err != nil {
		t.Fatalf("Fetch() error = %v", err)
	}
	if state == nil {
		t.Error("expected non-nil returned state")
	}
	if len(vulns) != 1 {
		t.Fatalf("got %d vulnerabilities, want 1", len(vulns))
	}

	v := vulns[0]
	if v.ID != "GHSA-aaaa-bbbb-cccc" {
		t.Errorf("ID = %q", v.ID)
	}
	if v.CVEID != "CVE-2026-0001" {
		t.Errorf("CVEID = %q", v.CVEID)
	}
	if v.Source != "ghsa" {
		t.Errorf("Source = %q, want ghsa", v.Source)
	}
	if v.Title != "nginx issue" {
		t.Errorf("Title = %q", v.Title)
	}
	if v.Severity != "HIGH" {
		t.Errorf("Severity = %q, want HIGH", v.Severity)
	}
	if v.CVSSScore != 8.1 {
		t.Errorf("CVSSScore = %v, want 8.1", v.CVSSScore)
	}
	if v.URL != "https://github.com/advisories/GHSA-aaaa-bbbb-cccc" {
		t.Errorf("URL = %q", v.URL)
	}
	if len(v.Products) != 1 || v.Products[0] != "npm example-pkg" {
		t.Errorf("Products = %v", v.Products)
	}
}

func TestFetchSkipsWithdrawnAdvisories(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, "[%s,%s]",
			advisoryJSON("GHSA-live", "CVE-2026-0001", "live one", false),
			advisoryJSON("GHSA-withdrawn", "CVE-2026-0002", "withdrawn one", true),
		)
	}))
	defer srv.Close()

	p := New(srv.URL, "", 5*time.Second)
	vulns, _, err := p.Fetch(context.Background(), nil)
	if err != nil {
		t.Fatalf("Fetch() error = %v", err)
	}
	if len(vulns) != 1 {
		t.Fatalf("got %d vulnerabilities, want 1 (withdrawn one skipped)", len(vulns))
	}
	if vulns[0].ID != "GHSA-live" {
		t.Errorf("got %q, want the non-withdrawn advisory", vulns[0].ID)
	}
}

func TestFetchFollowsPagination(t *testing.T) {
	var requests int
	var mux *http.ServeMux
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mux.ServeHTTP(w, r)
	}))
	defer srv.Close()

	mux = http.NewServeMux()
	mux.HandleFunc("/advisories", func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Header().Set("Link", fmt.Sprintf(`<%s/advisories/page2>; rel="next"`, srv.URL))
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, "[%s]", advisoryJSON("GHSA-page1", "CVE-2026-0001", "page one", false))
	})
	mux.HandleFunc("/advisories/page2", func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, "[%s]", advisoryJSON("GHSA-page2", "CVE-2026-0002", "page two", false))
	})

	p := New(srv.URL+"/advisories", "", 5*time.Second)
	p.pageDelayOverride = time.Millisecond
	vulns, _, err := p.Fetch(context.Background(), nil)
	if err != nil {
		t.Fatalf("Fetch() error = %v", err)
	}
	if requests != 2 {
		t.Errorf("made %d requests, want 2 (followed pagination)", requests)
	}
	if len(vulns) != 2 {
		t.Fatalf("got %d vulnerabilities, want 2", len(vulns))
	}
}

func TestFetchSendsAuthorizationWhenTokenSet(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer test-token" {
			t.Errorf("Authorization header = %q, want %q", got, "Bearer test-token")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("[]"))
	}))
	defer srv.Close()

	p := New(srv.URL, "test-token", 5*time.Second)
	if _, _, err := p.Fetch(context.Background(), nil); err != nil {
		t.Fatalf("Fetch() error = %v", err)
	}
}

func TestFetchPropagatesErrorAndKeepsState(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	p := New(srv.URL, "", 5*time.Second)
	oldState := []byte("2026-01-01T00:00:00Z")
	_, state, err := p.Fetch(context.Background(), oldState)
	if err == nil {
		t.Fatal("expected error on HTTP 500")
	}
	if string(state) != string(oldState) {
		t.Errorf("state = %q, want unchanged %q", state, oldState)
	}
}

func TestNextPageURL(t *testing.T) {
	tests := []struct {
		name   string
		header string
		want   string
	}{
		{"no link header", "", ""},
		{"only last", `<https://api.github.com/advisories?page=5>; rel="last"`, ""},
		{"next present", `<https://api.github.com/advisories?after=abc>; rel="next", <https://api.github.com/advisories?page=5>; rel="last"`, "https://api.github.com/advisories?after=abc"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := nextPageURL(tt.header); got != tt.want {
				t.Errorf("nextPageURL(%q) = %q, want %q", tt.header, got, tt.want)
			}
		})
	}
}
