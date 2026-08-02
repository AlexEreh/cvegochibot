package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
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
	if err := store.SetScopeDigestSeverity(ctx, 1, 0, true, models.SeverityLow); err != nil {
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
	if _, err := store.SetBlockInstantDisabled(ctx, 1, 0, "b1", true); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SetBlockDigestSeverity(ctx, 1, 0, "b1", true, models.SeverityMedium); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddBlockBlacklist(ctx, 1, 0, "b1", "block phrase"); err != nil {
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
	if scope.Platform != models.PlatformTelegram {
		t.Errorf("scope.Platform = %q, want %q (chat ID 1 is a real Telegram-shaped ID, outside every reserved synthetic range)", scope.Platform, models.PlatformTelegram)
	}
	if scope.MinSeverity != models.SeverityHigh {
		t.Errorf("scope.MinSeverity = %v, want SeverityHigh", scope.MinSeverity)
	}
	if scope.InstantDisabled {
		t.Error("scope.InstantDisabled = true, want false (never touched for this scope)")
	}
	if !scope.DigestEnabled || scope.DigestMinSeverity != models.SeverityLow {
		t.Errorf("scope digest = (%v, %v), want (true, SeverityLow)", scope.DigestEnabled, scope.DigestMinSeverity)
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
	if !scope.Blocks[0].InstantDisabled {
		t.Error("block.InstantDisabled = false, want true")
	}
	if !scope.Blocks[0].DigestEnabled || scope.Blocks[0].DigestMinSeverity != models.SeverityMedium {
		t.Errorf("block digest = (%v, %v), want (true, SeverityMedium)", scope.Blocks[0].DigestEnabled, scope.Blocks[0].DigestMinSeverity)
	}
	if !slices.Equal(scope.Blocks[0].Blacklist, []string{"block phrase"}) {
		t.Errorf("block.Blacklist = %v, want [block phrase]", scope.Blocks[0].Blacklist)
	}
}

// TestListScopesPopulatesPlatformForSyntheticChatID proves ListScopes
// classifies a scope correctly whether its ChatID is a real Telegram ID or
// a synthetic one from a non-Telegram platform's reserved range — the two
// coexisting safely, with no schema-level "platform" column needed, is the
// whole point of models.PlatformForChatID's design (see its doc comment).
func TestListScopesPopulatesPlatformForSyntheticChatID(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	if err := store.AddKeyword(ctx, 1, 0, "nginx"); err != nil {
		t.Fatal(err)
	}
	ircChatID, _, err := store.GetOrCreateChannelIdentity(ctx, models.PlatformIRC, "#security", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AddKeyword(ctx, ircChatID, 0, "apache"); err != nil {
		t.Fatal(err)
	}

	scopes, err := store.ListScopes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(scopes) != 2 {
		t.Fatalf("got %d scopes, want 2", len(scopes))
	}

	byChatID := make(map[int64]models.Scope, len(scopes))
	for _, sc := range scopes {
		byChatID[sc.ChatID] = sc
	}
	if got := byChatID[1].Platform; got != models.PlatformTelegram {
		t.Errorf("scope(chat_id=1).Platform = %q, want %q", got, models.PlatformTelegram)
	}
	if got := byChatID[ircChatID].Platform; got != models.PlatformIRC {
		t.Errorf("scope(chat_id=%d).Platform = %q, want %q", ircChatID, got, models.PlatformIRC)
	}
}

func TestGetOrCreateChannelIdentityMintsAndReuses(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	chatID1, topicID1, err := store.GetOrCreateChannelIdentity(ctx, models.PlatformIRC, "#security", "")
	if err != nil {
		t.Fatalf("GetOrCreateChannelIdentity() error = %v", err)
	}
	if start, _ := models.ChatIDRangeStart(models.PlatformIRC); chatID1 < start || chatID1 >= start+models.ChatIDRangeWidth {
		t.Errorf("chatID = %d, want it inside the IRC reserved range starting at %d", chatID1, start)
	}
	if topicID1 != 0 {
		t.Errorf("topicID = %d, want 0 (IRC has no topic concept)", topicID1)
	}

	// Same native identifier again -> the exact same pair, not a new one.
	chatID1Again, topicID1Again, err := store.GetOrCreateChannelIdentity(ctx, models.PlatformIRC, "#security", "")
	if err != nil {
		t.Fatalf("GetOrCreateChannelIdentity() second call error = %v", err)
	}
	if chatID1Again != chatID1 || topicID1Again != topicID1 {
		t.Errorf("second call returned (%d, %d), want the same (%d, %d) as the first", chatID1Again, topicID1Again, chatID1, topicID1)
	}

	// A different native identifier, same platform -> a different chat_id,
	// still inside the platform's range.
	chatID2, _, err := store.GetOrCreateChannelIdentity(ctx, models.PlatformIRC, "#random", "")
	if err != nil {
		t.Fatalf("GetOrCreateChannelIdentity() for a second channel error = %v", err)
	}
	if chatID2 == chatID1 {
		t.Error("two different native channel IDs minted the same chat_id")
	}

	// A different platform entirely -> a chat_id from a disjoint range.
	chatID3, _, err := store.GetOrCreateChannelIdentity(ctx, models.PlatformMattermost, "channel-id-abc123", "")
	if err != nil {
		t.Fatalf("GetOrCreateChannelIdentity() for a different platform error = %v", err)
	}
	if models.PlatformForChatID(chatID3) != models.PlatformMattermost {
		t.Errorf("PlatformForChatID(%d) = %q, want %q", chatID3, models.PlatformForChatID(chatID3), models.PlatformMattermost)
	}
}

// TestGetOrCreateChannelIdentityDifferentNativeTopicIDsMintDifferentChatIDs
// locks in the actual (documented) behavior of the nativeTopicID parameter:
// unlike Telegram's real forum topics (many topicIDs sharing one chatID),
// two different nativeTopicIDs under the same nativeChannelID each mint
// their own independent chatID, with topicID always 0 — see
// GetOrCreateChannelIdentity's doc comment.
func TestGetOrCreateChannelIdentityDifferentNativeTopicIDsMintDifferentChatIDs(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	chatID1, topicID1, err := store.GetOrCreateChannelIdentity(ctx, models.PlatformMattermost, "channel-id-abc123", "thread-1")
	if err != nil {
		t.Fatal(err)
	}
	chatID2, topicID2, err := store.GetOrCreateChannelIdentity(ctx, models.PlatformMattermost, "channel-id-abc123", "thread-2")
	if err != nil {
		t.Fatal(err)
	}

	if chatID1 == chatID2 {
		t.Errorf("two different nativeTopicIDs under the same channel minted the same chat_id (%d) — want two independent chat_ids, per the current documented behavior", chatID1)
	}
	if topicID1 != 0 || topicID2 != 0 {
		t.Errorf("topicIDs = (%d, %d), want (0, 0) — minted topic_id is always 0 regardless of nativeTopicID", topicID1, topicID2)
	}
}

func TestGetOrCreateChannelIdentityCLIPlatform(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	chatID, topicID, err := store.GetOrCreateChannelIdentity(ctx, models.PlatformCLI, "local-session", "")
	if err != nil {
		t.Fatalf("GetOrCreateChannelIdentity(PlatformCLI) error = %v", err)
	}
	if models.PlatformForChatID(chatID) != models.PlatformCLI {
		t.Errorf("PlatformForChatID(%d) = %q, want %q", chatID, models.PlatformForChatID(chatID), models.PlatformCLI)
	}
	if topicID != 0 {
		t.Errorf("topicID = %d, want 0", topicID)
	}

	// Reuses the same pair on a second call, same as every other platform.
	chatID2, topicID2, err := store.GetOrCreateChannelIdentity(ctx, models.PlatformCLI, "local-session", "")
	if err != nil {
		t.Fatal(err)
	}
	if chatID2 != chatID || topicID2 != topicID {
		t.Errorf("second call returned (%d, %d), want the same (%d, %d) as the first", chatID2, topicID2, chatID, topicID)
	}
}

// TestGetOrCreateChannelIdentityRangeExhausted seeds a row at the last
// chat_id of the IRC range directly (minting the full 1e17-wide range for
// real would make this test impractically slow) to prove the exhaustion
// guard actually fires at the right boundary instead of silently
// overrunning into Mattermost's adjacent range.
func TestGetOrCreateChannelIdentityRangeExhausted(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	lastValidChatID := models.IRCChatIDRangeStart + models.ChatIDRangeWidth - 1
	if _, err := store.db.ExecContext(ctx,
		`INSERT INTO platform_channels (platform, native_channel_id, native_topic_id, chat_id, topic_id) VALUES (?, ?, '', ?, 0)`,
		models.PlatformIRC, "#already-at-the-boundary", lastValidChatID,
	); err != nil {
		t.Fatal(err)
	}

	_, _, err := store.GetOrCreateChannelIdentity(ctx, models.PlatformIRC, "#one-too-many", "")
	if err == nil {
		t.Fatal("GetOrCreateChannelIdentity() error = nil, want an error once the IRC range is exhausted")
	}
	if !strings.Contains(err.Error(), "exhausted") {
		t.Errorf("GetOrCreateChannelIdentity() error = %q, want it to mention the range being exhausted", err)
	}

	// Must not have leaked a row for the failed mint, and must not have
	// overrun into Mattermost's adjacent range.
	var count int
	if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM platform_channels WHERE native_channel_id = '#one-too-many'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Errorf("a failed mint left %d row(s) behind, want 0", count)
	}
}

func TestGetOrCreateChannelIdentityRejectsTelegramAndUnknownPlatforms(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	for _, platform := range []string{models.PlatformTelegram, "not-a-real-platform"} {
		if _, _, err := store.GetOrCreateChannelIdentity(ctx, platform, "whatever", ""); err == nil {
			t.Errorf("GetOrCreateChannelIdentity(platform=%q) error = nil, want an error (no reserved range for it)", platform)
		}
	}
}

func TestNativeChannelForChatIDRoundTrips(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	chatID, topicID, err := store.GetOrCreateChannelIdentity(ctx, models.PlatformMattermost, "channel-id-abc123", "")
	if err != nil {
		t.Fatal(err)
	}

	ci, ok, err := store.NativeChannelForChatID(ctx, chatID, topicID)
	if err != nil {
		t.Fatalf("NativeChannelForChatID() error = %v", err)
	}
	if !ok {
		t.Fatal("NativeChannelForChatID() ok = false, want true for a chat_id minted by GetOrCreateChannelIdentity")
	}
	want := ChannelIdentity{Platform: models.PlatformMattermost, NativeChannelID: "channel-id-abc123", NativeTopicID: ""}
	if ci != want {
		t.Errorf("NativeChannelForChatID() = %+v, want %+v", ci, want)
	}
}

func TestNativeChannelForChatIDUnknownReturnsFalse(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	// A real Telegram chat ID never has a platform_channels row.
	_, ok, err := store.NativeChannelForChatID(ctx, 12345, 0)
	if err != nil {
		t.Fatalf("NativeChannelForChatID() error = %v", err)
	}
	if ok {
		t.Error("NativeChannelForChatID() ok = true for a real Telegram chat ID, want false")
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

func TestScopeDigestSeverityDefaultsToDisabled(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	enabled, level, err := store.GetScopeDigestSeverity(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if enabled {
		t.Error("GetScopeDigestSeverity() on an unset scope: enabled = true, want false")
	}
	if level != models.SeverityAny {
		t.Errorf("GetScopeDigestSeverity() on an unset scope: level = %v, want SeverityAny", level)
	}

	if err := store.SetScopeDigestSeverity(ctx, 1, 0, true, models.SeverityLow); err != nil {
		t.Fatal(err)
	}
	enabled, level, err = store.GetScopeDigestSeverity(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !enabled || level != models.SeverityLow {
		t.Errorf("GetScopeDigestSeverity() after Set = (%v, %v), want (true, SeverityLow)", enabled, level)
	}

	// Setting digest severity does not disturb the instant threshold, and
	// vice versa — they're independent columns on the same row.
	if err := store.SetScopeSeverity(ctx, 1, 0, models.SeverityHigh); err != nil {
		t.Fatal(err)
	}
	enabled, level, err = store.GetScopeDigestSeverity(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !enabled || level != models.SeverityLow {
		t.Errorf("GetScopeDigestSeverity() after unrelated SetScopeSeverity = (%v, %v), want unchanged (true, SeverityLow)", enabled, level)
	}
	instant, err := store.GetScopeSeverity(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if instant != models.SeverityHigh {
		t.Errorf("GetScopeSeverity() = %v, want SeverityHigh", instant)
	}

	// Explicitly disabling again is a normal update, not an error.
	if err := store.SetScopeDigestSeverity(ctx, 1, 0, false, models.SeverityCritical); err != nil {
		t.Fatal(err)
	}
	enabled, _, err = store.GetScopeDigestSeverity(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if enabled {
		t.Error("GetScopeDigestSeverity() after disabling: enabled = true, want false")
	}
}

func TestScopeInstantDisabledDefaultsToFalse(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	disabled, err := store.GetScopeInstantDisabled(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if disabled {
		t.Error("GetScopeInstantDisabled() on an unset scope = true, want false (instant on by default)")
	}

	if err := store.SetScopeInstantDisabled(ctx, 1, 0, true); err != nil {
		t.Fatal(err)
	}
	disabled, err = store.GetScopeInstantDisabled(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !disabled {
		t.Error("GetScopeInstantDisabled() after Set(true) = false, want true")
	}

	// Setting instant-disabled does not disturb the severity threshold,
	// and vice versa — independent columns on the same row.
	if err := store.SetScopeSeverity(ctx, 1, 0, models.SeverityHigh); err != nil {
		t.Fatal(err)
	}
	disabled, err = store.GetScopeInstantDisabled(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !disabled {
		t.Error("GetScopeInstantDisabled() after unrelated SetScopeSeverity = false, want unchanged true")
	}

	if err := store.SetScopeInstantDisabled(ctx, 1, 0, false); err != nil {
		t.Fatal(err)
	}
	disabled, err = store.GetScopeInstantDisabled(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if disabled {
		t.Error("GetScopeInstantDisabled() after re-enabling: disabled = true, want false")
	}
}

func TestBlockInstantDisabledCRUD(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	_ = store.AddBlock(ctx, 1, 0, "digest-only")

	blocks, err := store.ListBlocks(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if blocks[0].InstantDisabled {
		t.Error("a freshly created block should have instant enabled by default")
	}

	ok, err := store.SetBlockInstantDisabled(ctx, 1, 0, "digest-only", true)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Error("SetBlockInstantDisabled() = false, want true for an existing block")
	}
	blocks, err = store.ListBlocks(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !blocks[0].InstantDisabled {
		t.Error("block InstantDisabled after Set(true) = false, want true")
	}

	ok, err = store.SetBlockInstantDisabled(ctx, 1, 0, "does-not-exist", true)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Error("SetBlockInstantDisabled() = true for a nonexistent block, want false")
	}
}

func TestBlockBlacklistCRUD(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	_ = store.AddBlock(ctx, 1, 0, "b1")
	_ = store.AddBlock(ctx, 1, 0, "b2")

	blocks, err := store.ListBlocks(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks[0].Blacklist) != 0 {
		t.Fatalf("a freshly created block should have an empty blacklist, got %v", blocks[0].Blacklist)
	}

	ok, err := store.AddBlockBlacklist(ctx, 1, 0, "b1", "test build")
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Error("AddBlockBlacklist() = false, want true for an existing block")
	}
	// Duplicate add is a harmless no-op, not an error or a duplicate entry.
	if _, err := store.AddBlockBlacklist(ctx, 1, 0, "b1", "test build"); err != nil {
		t.Fatalf("AddBlockBlacklist() duplicate error = %v", err)
	}

	ok, err = store.AddBlockBlacklist(ctx, 1, 0, "does-not-exist", "x")
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Error("AddBlockBlacklist() = true for a nonexistent block, want false")
	}

	blocks, err = store.ListBlocks(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	byName := make(map[string]models.Block, len(blocks))
	for _, blk := range blocks {
		byName[blk.Name] = blk
	}
	if !slices.Equal(byName["b1"].Blacklist, []string{"test build"}) {
		t.Errorf("b1.Blacklist = %v, want [test build]", byName["b1"].Blacklist)
	}
	if len(byName["b2"].Blacklist) != 0 {
		t.Errorf("b2.Blacklist = %v, want empty — a term added to b1 must not leak into b2", byName["b2"].Blacklist)
	}

	removed, err := store.RemoveBlockBlacklist(ctx, 1, 0, "b1", "test build")
	if err != nil {
		t.Fatal(err)
	}
	if !removed {
		t.Error("RemoveBlockBlacklist() = false, want true for a present term")
	}
	removed, err = store.RemoveBlockBlacklist(ctx, 1, 0, "b1", "test build")
	if err != nil {
		t.Fatal(err)
	}
	if removed {
		t.Error("RemoveBlockBlacklist() = true for an already-removed term, want false")
	}

	blocks, err = store.ListBlocks(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, blk := range blocks {
		if blk.Name == "b1" && len(blk.Blacklist) != 0 {
			t.Errorf("b1.Blacklist after removal = %v, want empty", blk.Blacklist)
		}
	}
}

func TestDeleteBlockCascadesBlacklist(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	_ = store.AddBlock(ctx, 1, 0, "b1")
	if _, err := store.AddBlockBlacklist(ctx, 1, 0, "b1", "test build"); err != nil {
		t.Fatal(err)
	}

	if _, err := store.DeleteBlock(ctx, 1, 0, "b1"); err != nil {
		t.Fatal(err)
	}

	blacklists, err := store.blockBlacklists(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(blacklists) != 0 {
		t.Errorf("block_blacklist rows survived block deletion: %v, want cascaded away", blacklists)
	}
}

func TestBlockDigestSeverityCRUD(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	_ = store.AddBlock(ctx, 1, 0, "critical-only")

	blocks, err := store.ListBlocks(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if blocks[0].DigestEnabled {
		t.Error("a freshly created block should have digest disabled by default")
	}

	ok, err := store.SetBlockDigestSeverity(ctx, 1, 0, "critical-only", true, models.SeverityMedium)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Error("SetBlockDigestSeverity() = false, want true for an existing block")
	}
	blocks, err = store.ListBlocks(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !blocks[0].DigestEnabled || blocks[0].DigestMinSeverity != models.SeverityMedium {
		t.Errorf("block digest settings = (%v, %v), want (true, SeverityMedium)", blocks[0].DigestEnabled, blocks[0].DigestMinSeverity)
	}

	ok, err = store.SetBlockDigestSeverity(ctx, 1, 0, "does-not-exist", true, models.SeverityLow)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Error("SetBlockDigestSeverity() = true for a nonexistent block, want false")
	}
}

func TestDigestQueueLifecycle(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	if err := store.UpsertVulnerabilitySource(ctx, "CVE-2024-0001", "nvd", "CVE-2024-0001", "nginx issue", "https://example.com/1", "nginx issue", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertVulnerabilitySource(ctx, "CVE-2024-0002", "nvd", "CVE-2024-0002", "postgresql issue", "https://example.com/2", "postgresql issue", time.Now()); err != nil {
		t.Fatal(err)
	}

	scopes, err := store.ListDigestScopes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(scopes) != 0 {
		t.Fatalf("ListDigestScopes() before queuing anything = %v, want empty", scopes)
	}

	if err := store.QueueDigest(ctx, 1, 0, "CVE-2024-0001", "critical-only", "nginx"); err != nil {
		t.Fatal(err)
	}
	if err := store.QueueDigest(ctx, 1, 0, "CVE-2024-0002", "", "postgresql"); err != nil {
		t.Fatal(err)
	}
	// Re-queuing the same (scope, group_key) is a harmless no-op, not an
	// error or a duplicate row — a re-matched vuln before its digest went
	// out shouldn't appear twice.
	if err := store.QueueDigest(ctx, 1, 0, "CVE-2024-0001", "critical-only", "nginx"); err != nil {
		t.Fatal(err)
	}

	scopes, err = store.ListDigestScopes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(scopes) != 1 || scopes[0].ChatID != 1 || scopes[0].TopicID != 0 {
		t.Fatalf("ListDigestScopes() = %+v, want exactly [{1 0}]", scopes)
	}
	if scopes[0].Platform != models.PlatformTelegram {
		t.Errorf("ListDigestScopes()[0].Platform = %q, want %q", scopes[0].Platform, models.PlatformTelegram)
	}

	entries, err := store.ListDigestQueue(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("ListDigestQueue() returned %d entries, want 2", len(entries))
	}
	byKey := make(map[string]models.DigestEntry, len(entries))
	for _, e := range entries {
		byKey[e.GroupKey] = e
	}
	nginx, ok := byKey["CVE-2024-0001"]
	if !ok {
		t.Fatal("missing CVE-2024-0001 in digest queue")
	}
	if nginx.Block != "critical-only" || nginx.Keyword != "nginx" || nginx.Title != "nginx issue" || nginx.URL != "https://example.com/1" {
		t.Errorf("CVE-2024-0001 entry = %+v, unexpected fields", nginx)
	}
	if !slices.Equal(nginx.Sources, []string{"nvd"}) {
		t.Errorf("CVE-2024-0001 sources = %v, want [nvd]", nginx.Sources)
	}
	pg, ok := byKey["CVE-2024-0002"]
	if !ok {
		t.Fatal("missing CVE-2024-0002 in digest queue")
	}
	if pg.Block != "" || pg.Keyword != "postgresql" {
		t.Errorf("CVE-2024-0002 entry = %+v, want default-set match (Block empty)", pg)
	}

	// A different scope sees nothing queued for it.
	otherScope, err := store.ListDigestQueue(ctx, 2, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(otherScope) != 0 {
		t.Errorf("ListDigestQueue() for an unrelated scope = %v, want empty", otherScope)
	}

	if err := store.ClearDigestQueueItems(ctx, 1, 0, []string{"CVE-2024-0001", "CVE-2024-0002"}); err != nil {
		t.Fatal(err)
	}
	entries, err = store.ListDigestQueue(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("ListDigestQueue() after ClearDigestQueueItems() = %v, want empty", entries)
	}
	scopes, err = store.ListDigestScopes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(scopes) != 0 {
		t.Errorf("ListDigestScopes() after clearing the only scope = %v, want empty", scopes)
	}
}

// TestClearDigestQueueItemsIsScopedNotBlanket is the core correctness
// property ClearDigestQueueItems exists for: it must remove exactly the
// group keys it's given, leaving anything else queued for that same scope
// untouched — the fix for a real TOCTOU data-loss bug where a blanket
// "clear everything for this scope" could delete an item that was queued
// concurrently (by the scanner's independent poll-loop goroutine) after a
// digest send had already read the queue but before it cleared it, without
// that item ever having been part of the digest that was actually sent.
func TestClearDigestQueueItemsIsScopedNotBlanket(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	if err := store.UpsertVulnerabilitySource(ctx, "CVE-2024-0001", "nvd", "CVE-2024-0001", "nginx issue", "https://example.com/1", "nginx issue", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertVulnerabilitySource(ctx, "CVE-2024-0002", "nvd", "CVE-2024-0002", "postgresql issue", "https://example.com/2", "postgresql issue", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := store.QueueDigest(ctx, 1, 0, "CVE-2024-0001", "", "nginx"); err != nil {
		t.Fatal(err)
	}
	if err := store.QueueDigest(ctx, 1, 0, "CVE-2024-0002", "", "postgresql"); err != nil {
		t.Fatal(err)
	}

	// Only clear CVE-2024-0001 — standing in for "this is what was actually
	// included in the digest that was just sent".
	if err := store.ClearDigestQueueItems(ctx, 1, 0, []string{"CVE-2024-0001"}); err != nil {
		t.Fatal(err)
	}

	scopes, err := store.ListDigestScopes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(scopes) != 1 {
		t.Errorf("ListDigestScopes() = %v, want the scope to still appear (CVE-2024-0002 is still queued)", scopes)
	}

	entries, err := store.ListDigestQueue(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].GroupKey != "CVE-2024-0002" {
		t.Errorf("ListDigestQueue() after partial clear = %+v, want only CVE-2024-0002 to remain", entries)
	}
}

func TestClearDigestQueueItemsEmptyIsNoOp(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	if err := store.UpsertVulnerabilitySource(ctx, "CVE-2024-0001", "nvd", "CVE-2024-0001", "nginx issue", "https://example.com/1", "nginx issue", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := store.QueueDigest(ctx, 1, 0, "CVE-2024-0001", "", "nginx"); err != nil {
		t.Fatal(err)
	}

	if err := store.ClearDigestQueueItems(ctx, 1, 0, nil); err != nil {
		t.Fatalf("ClearDigestQueueItems(nil) error = %v, want a no-op, not an error", err)
	}

	entries, err := store.ListDigestQueue(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("ListDigestQueue() after ClearDigestQueueItems(nil) = %v, want the item untouched", entries)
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

func TestClearScope(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	// Populate every kind of setting a scope can have, for chat 1 and,
	// separately, chat 2 — chat 2 is the control: ClearScope(1, 0) must not
	// touch it.
	for _, chatID := range []int64{1, 2} {
		if err := store.AddKeyword(ctx, chatID, 0, "nginx"); err != nil {
			t.Fatal(err)
		}
		if err := store.AddSource(ctx, chatID, 0, "nvd"); err != nil {
			t.Fatal(err)
		}
		if err := store.SetScopeSeverity(ctx, chatID, 0, models.SeverityHigh); err != nil {
			t.Fatal(err)
		}
		if err := store.SetScopeDigestSeverity(ctx, chatID, 0, true, models.SeverityLow); err != nil {
			t.Fatal(err)
		}
		if err := store.SetScopeInstantDisabled(ctx, chatID, 0, true); err != nil {
			t.Fatal(err)
		}
		if err := store.AddBlock(ctx, chatID, 0, "critical-only"); err != nil {
			t.Fatal(err)
		}
		if _, err := store.AddBlockKeyword(ctx, chatID, 0, "critical-only", "postgresql"); err != nil {
			t.Fatal(err)
		}
		if _, err := store.SetBlockInstantDisabled(ctx, chatID, 0, "critical-only", true); err != nil {
			t.Fatal(err)
		}
		if err := store.AddBlacklist(ctx, chatID, 0, "test build"); err != nil {
			t.Fatal(err)
		}
		groupKey := fmt.Sprintf("CVE-2024-000%d", chatID)
		if err := store.UpsertVulnerabilitySource(ctx, groupKey, "nvd", groupKey, "nginx issue", "https://example.com", "nginx issue", time.Now()); err != nil {
			t.Fatal(err)
		}
		if err := store.QueueDigest(ctx, chatID, 0, groupKey, "critical-only", "nginx"); err != nil {
			t.Fatal(err)
		}
	}

	if err := store.ClearScope(ctx, 1, 0); err != nil {
		t.Fatalf("ClearScope() error = %v", err)
	}

	// Chat 1 is fully reset.
	if kws, err := store.ListKeywords(ctx, 1, 0); err != nil || len(kws) != 0 {
		t.Errorf("chat 1 keywords after ClearScope() = %v (err=%v), want empty", kws, err)
	}
	if srcs, err := store.ListSources(ctx, 1, 0); err != nil || len(srcs) != 0 {
		t.Errorf("chat 1 sources after ClearScope() = %v (err=%v), want empty", srcs, err)
	}
	if level, err := store.GetScopeSeverity(ctx, 1, 0); err != nil || level != models.SeverityAny {
		t.Errorf("chat 1 severity after ClearScope() = %v (err=%v), want SeverityAny (reset)", level, err)
	}
	if enabled, _, err := store.GetScopeDigestSeverity(ctx, 1, 0); err != nil || enabled {
		t.Errorf("chat 1 digest severity after ClearScope(): enabled=%v (err=%v), want false (reset)", enabled, err)
	}
	if disabled, err := store.GetScopeInstantDisabled(ctx, 1, 0); err != nil || disabled {
		t.Errorf("chat 1 instant-disabled after ClearScope() = %v (err=%v), want false (reset)", disabled, err)
	}
	if blocks, err := store.ListBlocks(ctx, 1, 0); err != nil || len(blocks) != 0 {
		t.Errorf("chat 1 blocks after ClearScope() = %v (err=%v), want empty", blocks, err)
	}
	if bl, err := store.ListBlacklist(ctx, 1, 0); err != nil || len(bl) != 0 {
		t.Errorf("chat 1 blacklist after ClearScope() = %v (err=%v), want empty", bl, err)
	}
	if entries, err := store.ListDigestQueue(ctx, 1, 0); err != nil || len(entries) != 0 {
		t.Errorf("chat 1 digest queue after ClearScope() = %v (err=%v), want empty — a pending digest item must not survive a full scope reset", entries, err)
	}
	var orphanedKeywords int
	if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM block_keywords`).Scan(&orphanedKeywords); err != nil {
		t.Fatal(err)
	}
	if orphanedKeywords != 1 { // chat 2's "postgresql" should be the only one left
		t.Errorf("block_keywords rows after ClearScope(1) = %d, want 1 (only chat 2's, cascaded correctly for chat 1)", orphanedKeywords)
	}

	// Chat 2 is untouched.
	if kws, err := store.ListKeywords(ctx, 2, 0); err != nil || len(kws) != 1 {
		t.Errorf("chat 2 keywords after clearing chat 1 = %v (err=%v), want unaffected", kws, err)
	}
	if srcs, err := store.ListSources(ctx, 2, 0); err != nil || len(srcs) != 1 {
		t.Errorf("chat 2 sources after clearing chat 1 = %v (err=%v), want unaffected", srcs, err)
	}
	if level, err := store.GetScopeSeverity(ctx, 2, 0); err != nil || level != models.SeverityHigh {
		t.Errorf("chat 2 severity after clearing chat 1 = %v (err=%v), want unaffected (SeverityHigh)", level, err)
	}
	if disabled, err := store.GetScopeInstantDisabled(ctx, 2, 0); err != nil || !disabled {
		t.Errorf("chat 2 instant-disabled after clearing chat 1 = %v (err=%v), want unaffected (true)", disabled, err)
	}
	if blocks, err := store.ListBlocks(ctx, 2, 0); err != nil || len(blocks) != 1 {
		t.Errorf("chat 2 blocks after clearing chat 1 = %v (err=%v), want unaffected", blocks, err)
	} else if !blocks[0].InstantDisabled {
		t.Errorf("chat 2 block instant-disabled after clearing chat 1 = %v, want unaffected (true)", blocks[0].InstantDisabled)
	}
	if bl, err := store.ListBlacklist(ctx, 2, 0); err != nil || len(bl) != 1 {
		t.Errorf("chat 2 blacklist after clearing chat 1 = %v (err=%v), want unaffected", bl, err)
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

	if err := store.UpsertVulnerabilitySource(ctx, "CVE-2024-0003", "nvd", "CVE-2024-0003", "queued", "https://example.com/3", "CVE-2024-0003\nqueued", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := store.QueueDigest(ctx, 1, 0, "CVE-2024-0003", "", "queued"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, `UPDATE digest_queue SET queued_at = ? WHERE group_key = ?`, old, "CVE-2024-0003"); err != nil {
		t.Fatal(err)
	}

	cutoff := time.Now().Add(-180 * 24 * time.Hour)
	seenRemoved, sourcesRemoved, digestRemoved, err := store.Prune(ctx, cutoff)
	if err != nil {
		t.Fatalf("Prune() error = %v", err)
	}
	if seenRemoved != 1 {
		t.Errorf("seenRemoved = %d, want 1", seenRemoved)
	}
	if sourcesRemoved != 1 {
		t.Errorf("sourcesRemoved = %d, want 1", sourcesRemoved)
	}
	if digestRemoved != 1 {
		t.Errorf("digestRemoved = %d, want 1", digestRemoved)
	}

	if entries, err := store.ListDigestQueue(ctx, 1, 0); err != nil {
		t.Fatal(err)
	} else if len(entries) != 0 {
		t.Errorf("stale digest_queue row should have been pruned, got %v", entries)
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
	if _, _, _, err := store.Prune(ctx, time.Now().Add(time.Second)); err != nil {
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

// TestOpenMigratesDigestColumnsDisabledByDefault guards the specific
// upgrade-safety property the digest feature depends on: a scope_settings
// or blocks row that existed before digest_enabled/digest_min_severity did
// must come back with digest disabled after migration, not silently start
// holding back everything below its instant threshold for a digest nobody
// configured. See models.Vulnerability.Tier's doc comment for why this
// matters enough to test the actual ALTER TABLE path, not just the Go
// zero-value default.
func TestOpenMigratesDigestColumnsDisabledByDefault(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "legacy-digest.db")

	legacy, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("opening legacy db: %v", err)
	}
	if _, err := legacy.ExecContext(ctx, `
		CREATE TABLE scope_settings (
			chat_id      INTEGER NOT NULL,
			topic_id     INTEGER NOT NULL DEFAULT 0,
			min_severity INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (chat_id, topic_id)
		);
		CREATE TABLE blocks (
			id           INTEGER PRIMARY KEY AUTOINCREMENT,
			chat_id      INTEGER NOT NULL,
			topic_id     INTEGER NOT NULL DEFAULT 0,
			name         TEXT NOT NULL COLLATE NOCASE,
			min_severity INTEGER NOT NULL DEFAULT 0,
			created_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			UNIQUE (chat_id, topic_id, name)
		);
	`); err != nil {
		t.Fatalf("creating legacy tables: %v", err)
	}
	if _, err := legacy.ExecContext(ctx,
		`INSERT INTO scope_settings (chat_id, topic_id, min_severity) VALUES (1, 0, ?)`, int(models.SeverityHigh),
	); err != nil {
		t.Fatalf("seeding legacy scope_settings row: %v", err)
	}
	if _, err := legacy.ExecContext(ctx,
		`INSERT INTO blocks (chat_id, topic_id, name, min_severity) VALUES (1, 0, 'critical-only', ?)`, int(models.SeverityCritical),
	); err != nil {
		t.Fatalf("seeding legacy blocks row: %v", err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatalf("closing legacy db: %v", err)
	}

	store, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("Open() on a pre-digest database error = %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	for _, tbl := range []string{"scope_settings", "blocks"} {
		for _, col := range []string{"digest_enabled", "digest_min_severity", "instant_disabled"} {
			has, err := hasColumn(ctx, store.db, tbl, col)
			if err != nil {
				t.Fatal(err)
			}
			if !has {
				t.Errorf("expected %s.%s to exist after Open()", tbl, col)
			}
		}
	}

	// Pre-existing instant thresholds survived...
	instant, err := store.GetScopeSeverity(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if instant != models.SeverityHigh {
		t.Errorf("GetScopeSeverity() after migration = %v, want the pre-existing SeverityHigh", instant)
	}

	// ...and digest is off, not silently enabled at SeverityAny (which
	// would catch everything the pre-existing threshold used to drop).
	enabled, _, err := store.GetScopeDigestSeverity(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if enabled {
		t.Error("GetScopeDigestSeverity() after migrating a pre-digest scope_settings row: enabled = true, want false")
	}

	blocks, err := store.ListBlocks(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 1 || blocks[0].MinSeverity != models.SeverityCritical {
		t.Fatalf("ListBlocks() after migration = %+v, want the pre-existing critical-only block with SeverityCritical", blocks)
	}
	if blocks[0].DigestEnabled {
		t.Error("migrated block: DigestEnabled = true, want false")
	}

	// ...and instant notifications stay ON for a pre-existing scope/block —
	// the whole point of naming the field *Disabled rather than *Enabled
	// (see models.Vulnerability.Tier's doc comment): a migrated row's
	// instant_disabled column defaults to 0/false, meaning "not disabled."
	instantDisabled, err := store.GetScopeInstantDisabled(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if instantDisabled {
		t.Error("GetScopeInstantDisabled() after migrating a pre-instant-toggle scope_settings row = true, want false (instant stays on)")
	}
	if blocks[0].InstantDisabled {
		t.Error("migrated block: InstantDisabled = true, want false (instant stays on)")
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
	// Description is the representative source's match_text — the query
	// orders rows by (group_key, source), so "fstec" (alphabetically
	// before "nvd") is the one whose row builds the group here, same as
	// Title/URL. Same convention, and what feeds attack-chain candidate
	// gathering (see internal/bot/threatmodel.go's chainCandidates).
	if first.Description != "BDU:2024-00099\nуязвимость nginx" {
		t.Errorf("CVE-2024-0001 Description = %q, want the representative source's match_text", first.Description)
	}
	if first.Title != "уязвимость nginx" {
		t.Errorf("CVE-2024-0001 Title = %q, want the same representative source's title as Description came from", first.Title)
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
