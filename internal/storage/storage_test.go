package storage

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/alexereshkin/cvegochibot/internal/models"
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

func TestBlacklistCRUD(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	const chatID, topicID = 100, 0

	got, err := store.ListBlacklist(ctx, chatID, topicID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("expected an empty blacklist before any adds, got %v", got)
	}

	if err := store.AddBlacklist(ctx, chatID, topicID, "test build"); err != nil {
		t.Fatalf("AddBlacklist() error = %v", err)
	}
	if err := store.AddBlacklist(ctx, chatID, topicID, "test build"); err != nil {
		t.Fatalf("AddBlacklist() duplicate error = %v", err)
	}
	if err := store.AddBlacklist(ctx, chatID, topicID, "apache"); err != nil {
		t.Fatalf("AddBlacklist() error = %v", err)
	}

	got, err = store.ListBlacklist(ctx, chatID, topicID)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"apache", "test build"}; !slices.Equal(got, want) {
		t.Errorf("ListBlacklist() = %v, want %v", got, want)
	}

	removed, err := store.RemoveBlacklist(ctx, chatID, topicID, "apache")
	if err != nil {
		t.Fatalf("RemoveBlacklist() error = %v", err)
	}
	if !removed {
		t.Error("RemoveBlacklist() should report the row was removed")
	}

	removedAgain, err := store.RemoveBlacklist(ctx, chatID, topicID, "apache")
	if err != nil {
		t.Fatalf("RemoveBlacklist() error = %v", err)
	}
	if removedAgain {
		t.Error("RemoveBlacklist() should report false for an already-removed entry")
	}

	// A different chat/topic must not see this one's blacklist.
	other, err := store.ListBlacklist(ctx, chatID, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(other) != 0 {
		t.Errorf("a different topic should not see this one's blacklist, got %v", other)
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

func TestListScopesIncludesBlockOnlyScopes(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	// A chat with a block but no default keywords must still be
	// discovered — otherwise its block would never be checked against
	// incoming vulnerabilities.
	if err := store.AddBlock(ctx, 5, 0, "critical-only"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddBlockKeyword(ctx, 5, 0, "critical-only", "nginx"); err != nil {
		t.Fatal(err)
	}

	scopes, err := store.ListScopes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(scopes) != 1 {
		t.Fatalf("ListScopes() returned %d scopes, want 1", len(scopes))
	}
	if scopes[0].ChatID != 5 {
		t.Errorf("scope = %+v, want chat_id 5", scopes[0])
	}
	if len(scopes[0].Keywords) != 0 {
		t.Errorf("scope.Keywords = %v, want empty (no default keywords set)", scopes[0].Keywords)
	}
	if len(scopes[0].Blocks) != 1 || scopes[0].Blocks[0].Name != "critical-only" {
		t.Fatalf("scope.Blocks = %+v, want one block named critical-only", scopes[0].Blocks)
	}
	if !slices.Equal(scopes[0].Blocks[0].Keywords, []string{"nginx"}) {
		t.Errorf("block keywords = %v, want [nginx]", scopes[0].Blocks[0].Keywords)
	}
}

func TestListScopesPopulatesSeverityAndBlocks(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	if err := store.AddKeyword(ctx, 1, 0, "nginx"); err != nil {
		t.Fatal(err)
	}
	if err := store.SetScopeSeverity(ctx, 1, 0, models.SeverityHigh); err != nil {
		t.Fatal(err)
	}
	if err := store.AddBlock(ctx, 1, 0, "b1"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddBlockKeyword(ctx, 1, 0, "b1", "postgresql"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SetBlockSeverity(ctx, 1, 0, "b1", models.SeverityCritical); err != nil {
		t.Fatal(err)
	}
	if err := store.AddBlacklist(ctx, 1, 0, "test build"); err != nil {
		t.Fatal(err)
	}

	scopes, err := store.ListScopes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(scopes) != 1 {
		t.Fatalf("got %d scopes, want 1", len(scopes))
	}
	scope := scopes[0]
	if scope.MinSeverity != models.SeverityHigh {
		t.Errorf("scope.MinSeverity = %v, want SeverityHigh", scope.MinSeverity)
	}
	if !slices.Equal(scope.Blacklist, []string{"test build"}) {
		t.Errorf("scope.Blacklist = %v, want [test build]", scope.Blacklist)
	}
	if len(scope.Blocks) != 1 {
		t.Fatalf("got %d blocks, want 1", len(scope.Blocks))
	}
	if scope.Blocks[0].MinSeverity != models.SeverityCritical {
		t.Errorf("block.MinSeverity = %v, want SeverityCritical", scope.Blocks[0].MinSeverity)
	}
}

func TestScopeSeverityDefaultsToAny(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	level, err := store.GetScopeSeverity(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if level != models.SeverityAny {
		t.Errorf("GetScopeSeverity() on an unset scope = %v, want SeverityAny", level)
	}

	if err := store.SetScopeSeverity(ctx, 1, 0, models.SeverityMedium); err != nil {
		t.Fatal(err)
	}
	level, err = store.GetScopeSeverity(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if level != models.SeverityMedium {
		t.Errorf("GetScopeSeverity() after Set = %v, want SeverityMedium", level)
	}

	// Re-setting updates in place rather than erroring.
	if err := store.SetScopeSeverity(ctx, 1, 0, models.SeverityCritical); err != nil {
		t.Fatal(err)
	}
	level, err = store.GetScopeSeverity(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if level != models.SeverityCritical {
		t.Errorf("GetScopeSeverity() after re-Set = %v, want SeverityCritical", level)
	}
}

func TestBlockCRUD(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	blocks, err := store.ListBlocks(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 0 {
		t.Fatalf("expected no blocks before AddBlock, got %v", blocks)
	}

	if err := store.AddBlock(ctx, 1, 0, "critical-only"); err != nil {
		t.Fatal(err)
	}

	// Duplicate name (case-insensitive) is rejected with ErrBlockExists.
	if err := store.AddBlock(ctx, 1, 0, "Critical-Only"); !errors.Is(err, models.ErrBlockExists) {
		t.Errorf("AddBlock() with a duplicate name error = %v, want ErrBlockExists", err)
	}

	// A different chat/topic can reuse the same name freely.
	if err := store.AddBlock(ctx, 2, 0, "critical-only"); err != nil {
		t.Errorf("AddBlock() in a different scope should not collide: %v", err)
	}

	added, err := store.AddBlockKeyword(ctx, 1, 0, "critical-only", "nginx")
	if err != nil {
		t.Fatal(err)
	}
	if !added {
		t.Error("AddBlockKeyword() = false, want true for an existing block")
	}
	if _, err := store.AddBlockKeyword(ctx, 1, 0, "critical-only", "iptables"); err != nil {
		t.Fatal(err)
	}

	// Adding to a nonexistent block reports false, not an error.
	added, err = store.AddBlockKeyword(ctx, 1, 0, "does-not-exist", "nft")
	if err != nil {
		t.Fatal(err)
	}
	if added {
		t.Error("AddBlockKeyword() = true for a nonexistent block, want false")
	}

	blocks, err = store.ListBlocks(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 1 || blocks[0].Name != "critical-only" {
		t.Fatalf("ListBlocks() = %+v, want one block named critical-only", blocks)
	}
	if !slices.Equal(blocks[0].Keywords, []string{"iptables", "nginx"}) {
		t.Errorf("block keywords = %v, want [iptables nginx] (alphabetical)", blocks[0].Keywords)
	}

	ok, err := store.SetBlockSeverity(ctx, 1, 0, "critical-only", models.SeverityCritical)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Error("SetBlockSeverity() = false, want true for an existing block")
	}
	blocks, err = store.ListBlocks(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if blocks[0].MinSeverity != models.SeverityCritical {
		t.Errorf("block.MinSeverity = %v, want SeverityCritical", blocks[0].MinSeverity)
	}

	removed, err := store.RemoveBlockKeyword(ctx, 1, 0, "critical-only", "nginx")
	if err != nil {
		t.Fatal(err)
	}
	if !removed {
		t.Error("RemoveBlockKeyword() = false, want true")
	}
	blocks, err = store.ListBlocks(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(blocks[0].Keywords, []string{"iptables"}) {
		t.Errorf("block keywords after removal = %v, want [iptables]", blocks[0].Keywords)
	}

	deleted, err := store.DeleteBlock(ctx, 1, 0, "critical-only")
	if err != nil {
		t.Fatal(err)
	}
	if !deleted {
		t.Error("DeleteBlock() = false, want true")
	}
	blocks, err = store.ListBlocks(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 0 {
		t.Errorf("expected no blocks after DeleteBlock(), got %v", blocks)
	}

	// Deleting again reports false, not an error.
	deleted, err = store.DeleteBlock(ctx, 1, 0, "critical-only")
	if err != nil {
		t.Fatal(err)
	}
	if deleted {
		t.Error("DeleteBlock() = true for an already-deleted block, want false")
	}
}

func TestDeleteBlockCascadesKeywords(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	if err := store.AddBlock(ctx, 1, 0, "b1"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddBlockKeyword(ctx, 1, 0, "b1", "nginx"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DeleteBlock(ctx, 1, 0, "b1"); err != nil {
		t.Fatal(err)
	}

	var count int
	if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM block_keywords`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Errorf("block_keywords rows after DeleteBlock() = %d, want 0 (should cascade)", count)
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

func TestThreatProfile(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	if _, ok, err := store.GetThreatProfile(ctx, 1, 0); err != nil {
		t.Fatal(err)
	} else if ok {
		t.Fatal("expected no profile before SetThreatProfile")
	}

	if err := store.SetThreatProfile(ctx, 1, 0, "nginx + postgres, отвечаю за бэкенд"); err != nil {
		t.Fatal(err)
	}

	desc, ok, err := store.GetThreatProfile(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !ok || desc != "nginx + postgres, отвечаю за бэкенд" {
		t.Errorf("GetThreatProfile() = (%q, %v), want the saved description", desc, ok)
	}

	// A different topic in the same chat must not see it.
	if _, ok, err := store.GetThreatProfile(ctx, 1, 5); err != nil {
		t.Fatal(err)
	} else if ok {
		t.Error("expected no profile for a different topic")
	}

	// Re-setting replaces in place rather than erroring or duplicating.
	if err := store.SetThreatProfile(ctx, 1, 0, "updated description"); err != nil {
		t.Fatal(err)
	}
	desc, ok, err = store.GetThreatProfile(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !ok || desc != "updated description" {
		t.Errorf("GetThreatProfile() after update = (%q, %v), want the replaced description", desc, ok)
	}

	deleted, err := store.DeleteThreatProfile(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !deleted {
		t.Error("DeleteThreatProfile() = false, want true for an existing profile")
	}
	if _, ok, err := store.GetThreatProfile(ctx, 1, 0); err != nil {
		t.Fatal(err)
	} else if ok {
		t.Error("expected no profile after DeleteThreatProfile")
	}

	deleted, err = store.DeleteThreatProfile(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if deleted {
		t.Error("DeleteThreatProfile() = true, want false when nothing to delete")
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

	if err := store.UpsertVulnerabilitySource(ctx, "CVE-2024-0001", "nvd", "CVE-2024-0001", "nginx issue", "https://nvd.nist.gov/vuln/detail/CVE-2024-0001", "CVE-2024-0001\nnginx issue", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertVulnerabilitySource(ctx, "CVE-2024-0001", "fstec", "BDU:2024-00099", "уязвимость nginx", "https://bdu.fstec.ru/vul/2024-00099", "BDU:2024-00099\nуязвимость nginx", time.Now()); err != nil {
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
	if err := store.UpsertVulnerabilitySource(ctx, "CVE-2024-0001", "nvd", "CVE-2024-0001", "nginx issue (updated)", "https://nvd.nist.gov/vuln/detail/CVE-2024-0001", "CVE-2024-0001\nnginx issue (updated)", time.Now()); err != nil {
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
	if err := store.UpsertVulnerabilitySource(ctx, "CVE-2024-0001", "nvd", "CVE-2024-0001", "old", "https://example.com/1", "CVE-2024-0001\nold", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertVulnerabilitySource(ctx, "CVE-2024-0002", "nvd", "CVE-2024-0002", "new", "https://example.com/2", "CVE-2024-0002\nnew", time.Now()); err != nil {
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

// TestOpenMigratesPreExistingDatabase guards the actual upgrade path: a
// database created before match_text existed must still open cleanly and
// gain the column, rather than CREATE TABLE IF NOT EXISTS silently leaving
// the old (matchless) shape in place forever.
func TestOpenMigratesPreExistingDatabase(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "legacy.db")

	// Build the table as it looked before match_text was added.
	legacy, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("opening legacy db: %v", err)
	}
	if _, err := legacy.ExecContext(ctx, `
		CREATE TABLE vulnerability_sources (
			group_key  TEXT NOT NULL,
			source     TEXT NOT NULL,
			vuln_id    TEXT NOT NULL,
			title      TEXT NOT NULL,
			url        TEXT NOT NULL,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY (group_key, source)
		)`); err != nil {
		t.Fatalf("creating legacy table: %v", err)
	}
	if _, err := legacy.ExecContext(ctx,
		`INSERT INTO vulnerability_sources (group_key, source, vuln_id, title, url) VALUES (?, ?, ?, ?, ?)`,
		"CVE-2024-0001", "nvd", "CVE-2024-0001", "pre-existing row", "https://example.com",
	); err != nil {
		t.Fatalf("seeding legacy row: %v", err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatalf("closing legacy db: %v", err)
	}

	// Opening through the real Store must migrate it, not error out.
	store, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("Open() on a pre-migration database error = %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	for _, col := range []string{"match_text", "vuln_updated_at"} {
		has, err := hasColumn(ctx, store.db, "vulnerability_sources", col)
		if err != nil {
			t.Fatal(err)
		}
		if !has {
			t.Errorf("expected %s column to exist after Open()", col)
		}
	}

	// The pre-existing row must have survived with an empty match_text
	// (the column's DEFAULT '') and a NULL vuln_updated_at, not been
	// dropped by the migration.
	refs, err := store.ListVulnerabilitySources(ctx, "CVE-2024-0001")
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 1 || refs[0].Title != "pre-existing row" {
		t.Errorf("ListVulnerabilitySources() = %v, want the pre-existing row intact", refs)
	}

	// New writes through the migrated store must work normally.
	if err := store.UpsertVulnerabilitySource(ctx, "CVE-2024-0002", "nvd", "CVE-2024-0002", "new row", "https://example.com/2", "CVE-2024-0002\nnew row", time.Now()); err != nil {
		t.Fatalf("UpsertVulnerabilitySource() after migration error = %v", err)
	}
}

func TestSearchVulnerabilities(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	// Same CVE, two sources: must appear once, with both sources listed.
	if err := store.UpsertVulnerabilitySource(ctx, "CVE-2024-0001", "nvd", "CVE-2024-0001", "nginx buffer overflow", "https://nvd.nist.gov/vuln/detail/CVE-2024-0001", "CVE-2024-0001\nnginx buffer overflow\nnginx", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertVulnerabilitySource(ctx, "CVE-2024-0001", "fstec", "BDU:2024-00099", "уязвимость nginx", "https://bdu.fstec.ru/vul/2024-00099", "BDU:2024-00099\nуязвимость nginx", time.Now()); err != nil {
		t.Fatal(err)
	}
	// A match only via a product name, not the title — must still be found
	// (this is exactly why match_text isn't just the title).
	if err := store.UpsertVulnerabilitySource(ctx, "CVE-2024-0002", "nvd", "CVE-2024-0002", "buffer overflow", "https://nvd.nist.gov/vuln/detail/CVE-2024-0002", "CVE-2024-0002\nbuffer overflow\nf5 nginx", time.Now()); err != nil {
		t.Fatal(err)
	}
	// Unrelated to "nginx" entirely.
	if err := store.UpsertVulnerabilitySource(ctx, "CVE-2024-0003", "nvd", "CVE-2024-0003", "openssh issue", "https://nvd.nist.gov/vuln/detail/CVE-2024-0003", "CVE-2024-0003\nopenssh issue\nopenssh", time.Now()); err != nil {
		t.Fatal(err)
	}

	results, err := store.SearchVulnerabilities(ctx, 1, 0, []string{"nginx"})
	if err != nil {
		t.Fatalf("SearchVulnerabilities() error = %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("got %d results, want 2 (CVE-2024-0001, CVE-2024-0002), got %+v", len(results), results)
	}

	byKey := make(map[string]models.LookbackResult, len(results))
	for _, r := range results {
		byKey[r.GroupKey] = r
	}

	first, ok := byKey["CVE-2024-0001"]
	if !ok {
		t.Fatal("expected CVE-2024-0001 in results")
	}
	if !slices.Equal(first.Sources, []string{"fstec", "nvd"}) {
		t.Errorf("CVE-2024-0001 sources = %v, want [fstec nvd]", first.Sources)
	}

	if _, ok := byKey["CVE-2024-0002"]; !ok {
		t.Error("expected CVE-2024-0002 (matched via product name, not title) in results")
	}
	if _, ok := byKey["CVE-2024-0003"]; ok {
		t.Error("did not expect the unrelated openssh CVE in nginx results")
	}
}

func TestSearchVulnerabilitiesEmptyKeywords(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	if err := store.UpsertVulnerabilitySource(ctx, "CVE-2024-0001", "nvd", "CVE-2024-0001", "nginx issue", "https://example.com", "CVE-2024-0001\nnginx issue", time.Now()); err != nil {
		t.Fatal(err)
	}

	results, err := store.SearchVulnerabilities(ctx, 1, 0, nil)
	if err != nil {
		t.Fatalf("SearchVulnerabilities() error = %v", err)
	}
	if len(results) != 0 {
		t.Errorf("got %d results for an empty keyword list, want 0", len(results))
	}
}

func TestSearchVulnerabilitiesOrderedNewestFirst(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	older := time.Now().Add(-30 * 24 * time.Hour)
	newer := time.Now()

	if err := store.UpsertVulnerabilitySource(ctx, "CVE-2024-0001", "nvd", "CVE-2024-0001", "nginx older", "https://example.com/1", "nginx older", older); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertVulnerabilitySource(ctx, "CVE-2024-0002", "nvd", "CVE-2024-0002", "nginx newer", "https://example.com/2", "nginx newer", newer); err != nil {
		t.Fatal(err)
	}

	results, err := store.SearchVulnerabilities(ctx, 1, 0, []string{"nginx"})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 {
		t.Fatalf("got %d results, want 2", len(results))
	}
	if results[0].GroupKey != "CVE-2024-0002" {
		t.Errorf("results[0] = %q, want the more recently updated CVE-2024-0002 first", results[0].GroupKey)
	}
}

// TestSearchVulnerabilitiesSortsByVulnTimeNotWriteTime guards against
// exactly the bug that produced a confusing /lookback ordering in
// production: a source's periodic re-poll re-upserts (and so bumps
// updated_at, the bookkeeping column) every vulnerability it still reports,
// including ones that are years old — most visibly a source's first-ever
// full backfill, which touches its entire history in one pass. If sorting
// used that bookkeeping timestamp, an old CVE would jump to the top of
// /lookback just because a source happened to re-report it "now". Sorting
// must instead use each vulnerability's own last-changed time
// (vuln_updated_at), which a re-poll only advances when the vulnerability
// itself was actually modified.
func TestSearchVulnerabilitiesSortsByVulnTimeNotWriteTime(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	genuinelyOld := time.Date(2022, 1, 1, 0, 0, 0, 0, time.UTC)
	genuinelyNew := time.Now()

	// Both upserted "now" (same bookkeeping updated_at) but with very
	// different vuln_updated_at values — simulating a backfill re-touching
	// an ancient CVE at the same wall-clock moment a genuinely fresh one
	// is first recorded.
	if err := store.UpsertVulnerabilitySource(ctx, "CVE-2022-0001", "fstec", "BDU:2022-00001", "old nginx issue", "https://example.com/old", "nginx old", genuinelyOld); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertVulnerabilitySource(ctx, "CVE-2026-0001", "nvd", "CVE-2026-0001", "new nginx issue", "https://example.com/new", "nginx new", genuinelyNew); err != nil {
		t.Fatal(err)
	}

	results, err := store.SearchVulnerabilities(ctx, 1, 0, []string{"nginx"})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 {
		t.Fatalf("got %d results, want 2", len(results))
	}
	if results[0].GroupKey != "CVE-2026-0001" {
		t.Errorf("results[0] = %q, want the genuinely recent CVE-2026-0001 first despite both rows sharing the same write time", results[0].GroupKey)
	}
}

// TestSearchVulnerabilitiesFallsBackToUpdatedAtWhenVulnUpdatedAtIsNull
// covers a database migrated from before vuln_updated_at existed: rows
// written by the old code path have it NULL, and SearchVulnerabilities must
// not crash on that or sort them as the epoch — it should fall back to the
// bookkeeping updated_at, same as before this column existed.
func TestSearchVulnerabilitiesFallsBackToUpdatedAtWhenVulnUpdatedAtIsNull(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	// Simulate a pre-migration row: written directly, bypassing
	// UpsertVulnerabilitySource, so vuln_updated_at stays NULL.
	if _, err := store.db.ExecContext(ctx,
		`INSERT INTO vulnerability_sources (group_key, source, vuln_id, title, url, match_text, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		"CVE-2024-0001", "nvd", "CVE-2024-0001", "nginx legacy row", "https://example.com/legacy", "nginx legacy row", time.Now(),
	); err != nil {
		t.Fatal(err)
	}

	results, err := store.SearchVulnerabilities(ctx, 1, 0, []string{"nginx"})
	if err != nil {
		t.Fatalf("SearchVulnerabilities() error = %v, want it to tolerate a NULL vuln_updated_at", err)
	}
	if len(results) != 1 || results[0].GroupKey != "CVE-2024-0001" {
		t.Errorf("results = %+v, want the legacy row found via its updated_at fallback", results)
	}
}

func TestSearchVulnerabilitiesMarksNotified(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	const chatID, topicID = 1, 0

	if err := store.UpsertVulnerabilitySource(ctx, "CVE-2024-0001", "nvd", "CVE-2024-0001", "nginx issue", "https://example.com/1", "nginx issue", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertVulnerabilitySource(ctx, "CVE-2024-0002", "nvd", "CVE-2024-0002", "nginx other issue", "https://example.com/2", "nginx other issue", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkSeen(ctx, chatID, topicID, "CVE-2024-0001"); err != nil {
		t.Fatal(err)
	}

	results, err := store.SearchVulnerabilities(ctx, chatID, topicID, []string{"nginx"})
	if err != nil {
		t.Fatal(err)
	}

	byKey := make(map[string]bool, len(results))
	for _, r := range results {
		byKey[r.GroupKey] = r.Notified
	}
	if !byKey["CVE-2024-0001"] {
		t.Error("expected CVE-2024-0001 to be marked Notified (MarkSeen was called for it)")
	}
	if byKey["CVE-2024-0002"] {
		t.Error("expected CVE-2024-0002 to be marked not Notified (MarkSeen was never called for it)")
	}
}

func TestSearchVulnerabilitiesNotifiedIsPerScope(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	if err := store.UpsertVulnerabilitySource(ctx, "CVE-2024-0001", "nvd", "CVE-2024-0001", "nginx issue", "https://example.com/1", "nginx issue", time.Now()); err != nil {
		t.Fatal(err)
	}
	// Seen in chat 1, but the query below is scoped to chat 2.
	if err := store.MarkSeen(ctx, 1, 0, "CVE-2024-0001"); err != nil {
		t.Fatal(err)
	}

	results, err := store.SearchVulnerabilities(ctx, 2, 0, []string{"nginx"})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Notified {
		t.Errorf("results = %+v, want CVE-2024-0001 not Notified for a scope that never saw it", results)
	}
}

func TestSearchVulnerabilitiesMarksBlacklisted(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	const chatID, topicID = 1, 0

	if err := store.UpsertVulnerabilitySource(ctx, "CVE-2024-0001", "nvd", "CVE-2024-0001", "nginx test build issue", "https://example.com/1", "nginx test build issue", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertVulnerabilitySource(ctx, "CVE-2024-0002", "nvd", "CVE-2024-0002", "nginx production issue", "https://example.com/2", "nginx production issue", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := store.AddBlacklist(ctx, chatID, topicID, "test build"); err != nil {
		t.Fatal(err)
	}

	results, err := store.SearchVulnerabilities(ctx, chatID, topicID, []string{"nginx"})
	if err != nil {
		t.Fatal(err)
	}

	// Both still come back — /lookback finds everything matching the
	// keyword; Blacklisted is a marker, not a filter.
	if len(results) != 2 {
		t.Fatalf("got %d results, want 2 (blacklist marks, doesn't filter, /lookback results)", len(results))
	}
	byKey := make(map[string]bool, len(results))
	for _, r := range results {
		byKey[r.GroupKey] = r.Blacklisted
	}
	if !byKey["CVE-2024-0001"] {
		t.Error("expected CVE-2024-0001 to be marked Blacklisted (contains 'test build')")
	}
	if byKey["CVE-2024-0002"] {
		t.Error("expected CVE-2024-0002 to not be marked Blacklisted")
	}
}
