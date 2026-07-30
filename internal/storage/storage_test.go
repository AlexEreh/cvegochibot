package storage

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "test.db")
	store, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func TestKeywordsCRUD(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	const chatID, topicID = 100, 0

	if err := store.AddKeyword(ctx, chatID, topicID, "nginx"); err != nil {
		t.Fatalf("AddKeyword() error = %v", err)
	}
	if err := store.AddKeyword(ctx, chatID, topicID, "nginx"); err != nil {
		t.Fatalf("AddKeyword() duplicate error = %v", err)
	}
	if err := store.AddKeyword(ctx, chatID, topicID, "iptables"); err != nil {
		t.Fatalf("AddKeyword() error = %v", err)
	}

	got, err := store.ListKeywords(ctx, chatID, topicID)
	if err != nil {
		t.Fatalf("ListKeywords() error = %v", err)
	}
	want := []string{"iptables", "nginx"}
	if !slices.Equal(got, want) {
		t.Errorf("ListKeywords() = %v, want %v", got, want)
	}

	removed, err := store.RemoveKeyword(ctx, chatID, topicID, "nginx")
	if err != nil {
		t.Fatalf("RemoveKeyword() error = %v", err)
	}
	if !removed {
		t.Error("RemoveKeyword() should report the row was removed")
	}

	removedAgain, err := store.RemoveKeyword(ctx, chatID, topicID, "nginx")
	if err != nil {
		t.Fatalf("RemoveKeyword() error = %v", err)
	}
	if removedAgain {
		t.Error("RemoveKeyword() should report false for an already-removed keyword")
	}
}

func TestKeywordsAreScopedPerChatAndTopic(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	if err := store.AddKeyword(ctx, 1, 0, "nginx"); err != nil {
		t.Fatal(err)
	}
	if err := store.AddKeyword(ctx, 1, 5, "iptables"); err != nil {
		t.Fatal(err)
	}
	if err := store.AddKeyword(ctx, 2, 0, "nft"); err != nil {
		t.Fatal(err)
	}

	chat1General, _ := store.ListKeywords(ctx, 1, 0)
	if !slices.Equal(chat1General, []string{"nginx"}) {
		t.Errorf("chat 1 general keywords = %v", chat1General)
	}
	chat1Topic5, _ := store.ListKeywords(ctx, 1, 5)
	if !slices.Equal(chat1Topic5, []string{"iptables"}) {
		t.Errorf("chat 1 topic 5 keywords = %v", chat1Topic5)
	}
	chat2, _ := store.ListKeywords(ctx, 2, 0)
	if !slices.Equal(chat2, []string{"nft"}) {
		t.Errorf("chat 2 keywords = %v", chat2)
	}
}

func TestSourcesCRUD(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	const chatID, topicID = 1, 0

	if err := store.AddSource(ctx, chatID, topicID, "nvd"); err != nil {
		t.Fatal(err)
	}
	if err := store.AddSource(ctx, chatID, topicID, "fstec"); err != nil {
		t.Fatal(err)
	}

	got, err := store.ListSources(ctx, chatID, topicID)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{"fstec", "nvd"}) {
		t.Errorf("ListSources() = %v", got)
	}

	removed, err := store.RemoveSource(ctx, chatID, topicID, "nvd")
	if err != nil {
		t.Fatal(err)
	}
	if !removed {
		t.Error("expected source to be removed")
	}
}

func TestSeenVulnerabilities(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	const chatID, topicID = 1, 0

	seen, err := store.IsSeen(ctx, chatID, topicID, "CVE-2024-0001")
	if err != nil {
		t.Fatal(err)
	}
	if seen {
		t.Error("should not be seen before MarkSeen")
	}

	if err := store.MarkSeen(ctx, chatID, topicID, "CVE-2024-0001"); err != nil {
		t.Fatal(err)
	}
	// Marking twice must not error (idempotent).
	if err := store.MarkSeen(ctx, chatID, topicID, "CVE-2024-0001"); err != nil {
		t.Fatal(err)
	}

	seen, err = store.IsSeen(ctx, chatID, topicID, "CVE-2024-0001")
	if err != nil {
		t.Fatal(err)
	}
	if !seen {
		t.Error("should be seen after MarkSeen")
	}
}

func TestProviderState(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	_, ok, err := store.GetProviderState(ctx, "nvd")
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Error("expected no state before first save")
	}

	if err := store.SetProviderState(ctx, "nvd", []byte("2024-01-01T00:00:00Z")); err != nil {
		t.Fatal(err)
	}

	state, ok, err := store.GetProviderState(ctx, "nvd")
	if err != nil {
		t.Fatal(err)
	}
	if !ok || string(state) != "2024-01-01T00:00:00Z" {
		t.Errorf("GetProviderState() = %q, %v", state, ok)
	}

	_, ran, err := store.ProviderLastRun(ctx, "nvd")
	if err != nil {
		t.Fatal(err)
	}
	if !ran {
		t.Error("expected ProviderLastRun to report the provider has run")
	}
}

func TestListScopes(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	if err := store.AddKeyword(ctx, 1, 0, "nginx"); err != nil {
		t.Fatal(err)
	}
	if err := store.AddSource(ctx, 1, 0, "nvd"); err != nil {
		t.Fatal(err)
	}
	if err := store.AddKeyword(ctx, 2, 7, "nft"); err != nil {
		t.Fatal(err)
	}

	scopes, err := store.ListScopes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(scopes) != 2 {
		t.Fatalf("ListScopes() returned %d scopes, want 2", len(scopes))
	}

	first := scopes[0]
	if first.ChatID != 1 || first.TopicID != 0 {
		t.Errorf("first scope = %+v", first)
	}
	if !slices.Equal(first.Keywords, []string{"nginx"}) {
		t.Errorf("first scope keywords = %v", first.Keywords)
	}
	if _, ok := first.Sources["nvd"]; !ok || len(first.Sources) != 1 {
		t.Errorf("first scope sources = %v, want just {nvd: <enabled_at>}", first.Sources)
	}

	second := scopes[1]
	if second.ChatID != 2 || second.TopicID != 7 {
		t.Errorf("second scope = %+v", second)
	}
}

func TestListSourcesWithEnabledAt(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	before := time.Now().Add(-time.Second)

	if err := store.AddSource(ctx, 1, 0, "nvd"); err != nil {
		t.Fatal(err)
	}

	enabledAt, err := store.ListSourcesWithEnabledAt(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	ts, ok := enabledAt["nvd"]
	if !ok {
		t.Fatal("expected nvd in ListSourcesWithEnabledAt result")
	}
	if ts.Before(before) {
		t.Errorf("enabled_at = %v, should be at or after %v", ts, before)
	}

	// Re-adding an already-enabled source must not reset its enabled_at
	// (that would re-open the historical-flood window it exists to close).
	if err := store.AddSource(ctx, 1, 0, "nvd"); err != nil {
		t.Fatal(err)
	}
	enabledAtAgain, err := store.ListSourcesWithEnabledAt(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !enabledAtAgain["nvd"].Equal(ts) {
		t.Errorf("enabled_at changed on re-add: was %v, now %v", ts, enabledAtAgain["nvd"])
	}
}

func TestVulnerabilitySources(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	refs, err := store.ListVulnerabilitySources(ctx, "CVE-2024-0001")
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 0 {
		t.Fatalf("expected no cross-references before any upsert, got %v", refs)
	}

	if err := store.UpsertVulnerabilitySource(ctx, "CVE-2024-0001", "nvd", "CVE-2024-0001", "nginx issue", "https://nvd.nist.gov/vuln/detail/CVE-2024-0001"); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertVulnerabilitySource(ctx, "CVE-2024-0001", "fstec", "BDU:2024-00099", "уязвимость nginx", "https://bdu.fstec.ru/vul/2024-00099"); err != nil {
		t.Fatal(err)
	}

	refs, err = store.ListVulnerabilitySources(ctx, "CVE-2024-0001")
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 2 {
		t.Fatalf("got %d cross-references, want 2", len(refs))
	}
	if refs[0].Source != "fstec" || refs[1].Source != "nvd" {
		t.Errorf("expected sources ordered alphabetically (fstec, nvd), got %v", refs)
	}

	// A different group key must not see these entries.
	unrelated, err := store.ListVulnerabilitySources(ctx, "CVE-2024-9999")
	if err != nil {
		t.Fatal(err)
	}
	if len(unrelated) != 0 {
		t.Errorf("expected no cross-references for an unrelated group key, got %v", unrelated)
	}

	// Re-upserting the same (group_key, source) updates in place rather
	// than duplicating.
	if err := store.UpsertVulnerabilitySource(ctx, "CVE-2024-0001", "nvd", "CVE-2024-0001", "nginx issue (updated)", "https://nvd.nist.gov/vuln/detail/CVE-2024-0001"); err != nil {
		t.Fatal(err)
	}
	refs, err = store.ListVulnerabilitySources(ctx, "CVE-2024-0001")
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 2 {
		t.Fatalf("re-upsert should update in place, got %d rows", len(refs))
	}
}

func TestPrune(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	if err := store.MarkSeen(ctx, 1, 0, "CVE-2024-0001"); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkSeen(ctx, 1, 0, "CVE-2024-0002"); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertVulnerabilitySource(ctx, "CVE-2024-0001", "nvd", "CVE-2024-0001", "old", "https://example.com/1"); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertVulnerabilitySource(ctx, "CVE-2024-0002", "nvd", "CVE-2024-0002", "new", "https://example.com/2"); err != nil {
		t.Fatal(err)
	}

	// Backdate CVE-2024-0001's rows to simulate age; CVE-2024-0002 keeps
	// its just-now timestamp.
	old := time.Now().Add(-365 * 24 * time.Hour)
	if _, err := store.db.ExecContext(ctx, `UPDATE seen_vulnerabilities SET seen_at = ? WHERE vuln_id = ?`, old, "CVE-2024-0001"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, `UPDATE vulnerability_sources SET updated_at = ? WHERE group_key = ?`, old, "CVE-2024-0001"); err != nil {
		t.Fatal(err)
	}

	cutoff := time.Now().Add(-180 * 24 * time.Hour)
	seenRemoved, sourcesRemoved, err := store.Prune(ctx, cutoff)
	if err != nil {
		t.Fatalf("Prune() error = %v", err)
	}
	if seenRemoved != 1 {
		t.Errorf("seenRemoved = %d, want 1", seenRemoved)
	}
	if sourcesRemoved != 1 {
		t.Errorf("sourcesRemoved = %d, want 1", sourcesRemoved)
	}

	if seen, err := store.IsSeen(ctx, 1, 0, "CVE-2024-0001"); err != nil {
		t.Fatal(err)
	} else if seen {
		t.Error("old seen_vulnerabilities row should have been pruned")
	}
	if seen, err := store.IsSeen(ctx, 1, 0, "CVE-2024-0002"); err != nil {
		t.Fatal(err)
	} else if !seen {
		t.Error("recent seen_vulnerabilities row should survive pruning")
	}

	if refs, err := store.ListVulnerabilitySources(ctx, "CVE-2024-0001"); err != nil {
		t.Fatal(err)
	} else if len(refs) != 0 {
		t.Errorf("old vulnerability_sources rows should have been pruned, got %v", refs)
	}
	if refs, err := store.ListVulnerabilitySources(ctx, "CVE-2024-0002"); err != nil {
		t.Fatal(err)
	} else if len(refs) != 1 {
		t.Errorf("recent vulnerability_sources row should survive pruning, got %v", refs)
	}
}

func TestVacuum(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	if err := store.MarkSeen(ctx, 1, 0, "CVE-2024-0001"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Prune(ctx, time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := store.Vacuum(ctx); err != nil {
		t.Fatalf("Vacuum() error = %v", err)
	}
}
