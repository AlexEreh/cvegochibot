package bot

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/alexereshkin/cvegochibot/internal/models"
)

func TestLookbackPageViewNoKeywords(t *testing.T) {
	b, _ := testBot(t)

	text, kb, err := b.lookbackPageView(context.Background(), 1, 0, 0)
	if err != nil {
		t.Fatalf("lookbackPageView() error = %v", err)
	}
	if kb != nil {
		t.Error("expected no keyboard when no keywords are configured")
	}
	if !strings.Contains(text, "не настроены") {
		t.Errorf("text = %q, want a message about missing keywords", text)
	}
	if !strings.Contains(text, "/settings") {
		t.Errorf("text = %q, want a hint pointing at /settings (keywords are button-only now)", text)
	}
}

// TestLookbackPageViewIncludesBlockOnlyScope guards against a real bug:
// lookbackPageView used to only search the scope's default keyword set, so
// a scope whose keywords live entirely in a block (no default keywords at
// all) incorrectly reported "not configured" even though it has active
// matching keywords.
func TestLookbackPageViewIncludesBlockOnlyScope(t *testing.T) {
	b, store := testBot(t)
	ctx := context.Background()
	_ = store.AddBlock(ctx, 1, 0, "critical-only")
	_, _ = store.AddBlockKeyword(ctx, 1, 0, "critical-only", "nginx")
	store.searchResults = makeLookbackResults(1)

	text, _, err := b.lookbackPageView(ctx, 1, 0, 0)
	if err != nil {
		t.Fatalf("lookbackPageView() error = %v", err)
	}
	if strings.Contains(text, "не настроены") {
		t.Errorf("text = %q, a block-only scope should not report keywords as unconfigured", text)
	}
	if !contains(store.lastSearchKeywords, "nginx") {
		t.Errorf("SearchVulnerabilities was called with %v, want it to include the block's keyword \"nginx\"", store.lastSearchKeywords)
	}
}

// TestLookbackPageViewCombinesDefaultAndBlockKeywords guards against the
// other half of the same bug: a scope with both default and block keywords
// must search by the union of both, not just the default set.
func TestLookbackPageViewCombinesDefaultAndBlockKeywords(t *testing.T) {
	b, store := testBot(t)
	ctx := context.Background()
	_ = store.AddKeyword(ctx, 1, 0, "postgresql")
	_ = store.AddBlock(ctx, 1, 0, "critical-only")
	_, _ = store.AddBlockKeyword(ctx, 1, 0, "critical-only", "nginx")
	store.searchResults = makeLookbackResults(1)

	if _, _, err := b.lookbackPageView(ctx, 1, 0, 0); err != nil {
		t.Fatalf("lookbackPageView() error = %v", err)
	}
	if !contains(store.lastSearchKeywords, "postgresql") || !contains(store.lastSearchKeywords, "nginx") {
		t.Errorf("SearchVulnerabilities was called with %v, want both the default keyword and the block's keyword", store.lastSearchKeywords)
	}
}

func TestScopeSearchKeywordsCombinesDefaultAndBlocks(t *testing.T) {
	b, store := testBot(t)
	ctx := context.Background()
	_ = store.AddKeyword(ctx, 1, 0, "postgresql")
	_ = store.AddBlock(ctx, 1, 0, "critical-only")
	_, _ = store.AddBlockKeyword(ctx, 1, 0, "critical-only", "nginx")
	_, _ = store.AddBlockKeyword(ctx, 1, 0, "critical-only", "iptables")

	got, err := b.scopeSearchKeywords(ctx, 1, 0)
	if err != nil {
		t.Fatalf("scopeSearchKeywords() error = %v", err)
	}
	for _, want := range []string{"postgresql", "nginx", "iptables"} {
		if !contains(got, want) {
			t.Errorf("scopeSearchKeywords() = %v, missing %q", got, want)
		}
	}
}

func TestScopeSearchKeywordsNoBlocks(t *testing.T) {
	b, store := testBot(t)
	ctx := context.Background()
	_ = store.AddKeyword(ctx, 1, 0, "postgresql")

	got, err := b.scopeSearchKeywords(ctx, 1, 0)
	if err != nil {
		t.Fatalf("scopeSearchKeywords() error = %v", err)
	}
	if len(got) != 1 || got[0] != "postgresql" {
		t.Errorf("scopeSearchKeywords() = %v, want [postgresql]", got)
	}
}

func contains(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}

func TestLookbackPageViewNoResults(t *testing.T) {
	b, store := testBot(t)
	ctx := context.Background()
	_ = store.AddKeyword(ctx, 1, 0, "nginx")
	// searchResults left empty.

	text, kb, err := b.lookbackPageView(ctx, 1, 0, 0)
	if err != nil {
		t.Fatalf("lookbackPageView() error = %v", err)
	}
	if kb != nil {
		t.Error("expected no keyboard when there are no results")
	}
	if !strings.Contains(text, "ничего не найдено") {
		t.Errorf("text = %q, want a not-found message", text)
	}
}

func TestLookbackPageViewNoResultsShowsSourceStatus(t *testing.T) {
	b, store := testBot(t)
	ctx := context.Background()
	_ = store.AddKeyword(ctx, 1, 0, "nginx")
	_ = store.AddSource(ctx, 1, 0, "nvd")
	_ = store.AddSource(ctx, 1, 0, "fstec")
	store.lastRun = map[string]time.Time{"nvd": time.Now().Add(-5 * time.Minute)}
	// fstec left out of lastRun, simulating a source that has never
	// completed a poll (e.g. silently failing every attempt).

	text, kb, err := b.lookbackPageView(ctx, 1, 0, 0)
	if err != nil {
		t.Fatalf("lookbackPageView() error = %v", err)
	}
	if kb != nil {
		t.Error("expected no keyboard when there are no results")
	}
	if !strings.Contains(text, "ничего не найдено") {
		t.Errorf("text = %q, want a not-found message", text)
	}
	if !strings.Contains(text, "NVD") || !strings.Contains(text, "мин. назад") {
		t.Errorf("text = %q, want nvd's poll status under its human-readable name", text)
	}
	if !strings.Contains(text, "БДУ ФСТЭК") || !strings.Contains(text, "ещё ни разу не опрошен") {
		t.Errorf("text = %q, want fstec marked as never polled under its human-readable name", text)
	}
}

func TestLookbackPageViewSinglePageHasNoKeyboard(t *testing.T) {
	b, store := testBot(t)
	ctx := context.Background()
	_ = store.AddKeyword(ctx, 1, 0, "nginx")
	store.searchResults = makeLookbackResults(3)

	text, kb, err := b.lookbackPageView(ctx, 1, 0, 0)
	if err != nil {
		t.Fatalf("lookbackPageView() error = %v", err)
	}
	if kb != nil {
		t.Error("expected no pagination keyboard when everything fits on one page")
	}
	if !strings.Contains(text, "Найдено по ключевым словам: <b>3</b>") {
		t.Errorf("text = %q, want a result count header", text)
	}
	for i := range 3 {
		if !strings.Contains(text, resultID(i)) {
			t.Errorf("text missing entry %d (%s)", i, resultID(i))
		}
	}
}

func TestLookbackPageViewPaginatesAndClampsPage(t *testing.T) {
	b, store := testBot(t)
	ctx := context.Background()
	_ = store.AddKeyword(ctx, 1, 0, "nginx")
	store.searchResults = makeLookbackResults(25) // 3 pages at 10/page

	// First page: only "Вперёд", no "Назад".
	text, kb, err := b.lookbackPageView(ctx, 1, 0, 0)
	if err != nil {
		t.Fatalf("lookbackPageView() error = %v", err)
	}
	if kb == nil || len(kb.InlineKeyboard) != 1 || len(kb.InlineKeyboard[0]) != 1 {
		t.Fatalf("page 0 keyboard = %+v, want exactly one button (Вперёд)", kb)
	}
	if !strings.Contains(kb.InlineKeyboard[0][0].Text, "Вперёд") {
		t.Errorf("page 0's only button = %q, want Вперёд", kb.InlineKeyboard[0][0].Text)
	}
	if !strings.Contains(text, "Страница 1 из 3") {
		t.Errorf("text = %q, want page indicator 1/3", text)
	}
	if !strings.Contains(text, resultID(0)) || strings.Contains(text, resultID(10)) {
		t.Error("page 0 should show entries 0-9 only")
	}

	// Middle page: both buttons.
	text, kb, err = b.lookbackPageView(ctx, 1, 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	if kb == nil || len(kb.InlineKeyboard) != 1 || len(kb.InlineKeyboard[0]) != 2 {
		t.Fatalf("page 1 keyboard = %+v, want two buttons (Назад, Вперёд)", kb)
	}
	if !strings.Contains(text, resultID(10)) || strings.Contains(text, resultID(0)) {
		t.Error("page 1 should show entries 10-19 only")
	}

	// Last page: only "Назад".
	text, kb, err = b.lookbackPageView(ctx, 1, 0, 2)
	if err != nil {
		t.Fatal(err)
	}
	if kb == nil || len(kb.InlineKeyboard) != 1 || len(kb.InlineKeyboard[0]) != 1 {
		t.Fatalf("last page keyboard = %+v, want exactly one button (Назад)", kb)
	}
	if !strings.Contains(kb.InlineKeyboard[0][0].Text, "Назад") {
		t.Errorf("last page's only button = %q, want Назад", kb.InlineKeyboard[0][0].Text)
	}
	if !strings.Contains(text, resultID(24)) {
		t.Error("last page should show the final entry")
	}

	// Out-of-range pages clamp instead of erroring or panicking.
	if _, _, err := b.lookbackPageView(ctx, 1, 0, -5); err != nil {
		t.Errorf("negative page: error = %v", err)
	}
	if _, _, err := b.lookbackPageView(ctx, 1, 0, 999); err != nil {
		t.Errorf("out-of-range page: error = %v", err)
	}
}

func TestLookbackLineEscapesHTMLAndLinksWhenURLPresent(t *testing.T) {
	r := models.LookbackResult{
		GroupKey: "CVE-2024-0001",
		Title:    "<b>evil</b> & nginx",
		URL:      "https://example.com/\"quote",
		Sources:  []string{"nvd", "fstec"},
	}

	got := lookbackLine(r)

	if strings.Contains(got, "<b>evil</b>") {
		t.Error("lookbackLine must escape HTML from untrusted title/URL fields")
	}
	if !strings.Contains(got, "&lt;b&gt;evil&lt;/b&gt;") {
		t.Error("expected escaped title in output")
	}
	if !strings.HasPrefix(got, "• <a href=\"") {
		t.Errorf("expected an HTML link when URL is present, got %q", got)
	}
	if !strings.Contains(got, "NVD, БДУ ФСТЭК") {
		t.Errorf("expected human-readable sources list in output, got %q", got)
	}
}

func TestLookbackLineNoLinkWhenURLMissing(t *testing.T) {
	r := models.LookbackResult{GroupKey: "CVE-2024-0002", Title: "no url", Sources: []string{"kev"}}

	got := lookbackLine(r)

	if strings.Contains(got, "<a href") {
		t.Errorf("did not expect a link when URL is empty, got %q", got)
	}
	if !strings.Contains(got, "CVE-2024-0002") {
		t.Errorf("expected the ID in output, got %q", got)
	}
}

// makeLookbackResults builds n distinct, strictly-decreasing-by-Updated
// results (so ordering in a rendered page is deterministic), IDs numbered
// so tests can check exactly which entries landed on which page.
func makeLookbackResults(n int) []models.LookbackResult {
	base := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	out := make([]models.LookbackResult, n)
	for i := range n {
		out[i] = models.LookbackResult{
			GroupKey: resultID(i),
			Title:    "issue",
			URL:      "https://example.com",
			Sources:  []string{"nvd"},
			Updated:  base.Add(-time.Duration(i) * time.Hour),
		}
	}
	return out
}

func resultID(i int) string {
	return "CVE-2024-" + string(rune('A'+i%26)) + string(rune('0'+i/26))
}
