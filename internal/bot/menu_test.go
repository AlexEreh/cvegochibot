package bot

import (
	"context"
	"sort"
	"strings"
	"testing"

	"github.com/alexereshkin/cvegochibot/internal/models"
	"github.com/alexereshkin/cvegochibot/internal/sources"
)

// fakeStore is a minimal in-memory Store for testing menu rendering without
// a real SQLite database.
type fakeStore struct {
	keywords      map[int]map[string]bool // topicID -> keyword -> present
	sources       map[int]map[string]bool // topicID -> source -> enabled
	searchResults []models.LookbackResult // canned response for SearchVulnerabilities
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		keywords: make(map[int]map[string]bool),
		sources:  make(map[int]map[string]bool),
	}
}

func (f *fakeStore) AddKeyword(_ context.Context, _ int64, topicID int, keyword string) error {
	if f.keywords[topicID] == nil {
		f.keywords[topicID] = make(map[string]bool)
	}
	f.keywords[topicID][keyword] = true
	return nil
}

func (f *fakeStore) RemoveKeyword(_ context.Context, _ int64, topicID int, keyword string) (bool, error) {
	if !f.keywords[topicID][keyword] {
		return false, nil
	}
	delete(f.keywords[topicID], keyword)
	return true, nil
}

func (f *fakeStore) ListKeywords(_ context.Context, _ int64, topicID int) ([]string, error) {
	out := make([]string, 0, len(f.keywords[topicID]))
	for kw := range f.keywords[topicID] {
		out = append(out, kw)
	}
	sort.Strings(out)
	return out, nil
}

func (f *fakeStore) AddSource(_ context.Context, _ int64, topicID int, source string) error {
	if f.sources[topicID] == nil {
		f.sources[topicID] = make(map[string]bool)
	}
	f.sources[topicID][source] = true
	return nil
}

func (f *fakeStore) RemoveSource(_ context.Context, _ int64, topicID int, source string) (bool, error) {
	if !f.sources[topicID][source] {
		return false, nil
	}
	delete(f.sources[topicID], source)
	return true, nil
}

func (f *fakeStore) ListSources(_ context.Context, _ int64, topicID int) ([]string, error) {
	out := make([]string, 0, len(f.sources[topicID]))
	for s := range f.sources[topicID] {
		out = append(out, s)
	}
	sort.Strings(out)
	return out, nil
}

func (f *fakeStore) SearchVulnerabilities(_ context.Context, _ []string) ([]models.LookbackResult, error) {
	return f.searchResults, nil
}

func testBot(t *testing.T) (*Bot, *fakeStore) {
	t.Helper()
	store := newFakeStore()
	registry := sources.NewRegistry(stubProvider("nvd"), stubProvider("fstec"))
	return &Bot{store: store, registry: registry}, store
}

// stubProvider is a no-op sources.Provider identified only by name, used to
// populate a registry for menu-rendering tests.
type stubProvider string

func (s stubProvider) Name() string { return string(s) }

func (s stubProvider) Fetch(context.Context, []byte) ([]models.Vulnerability, []byte, error) {
	return nil, nil, nil
}

func TestMainMenuView(t *testing.T) {
	b, store := testBot(t)
	ctx := context.Background()
	_ = store.AddKeyword(ctx, 1, 0, "nginx")
	_ = store.AddSource(ctx, 1, 0, "nvd")

	text, kb, err := b.mainMenuView(ctx, 1, 0)
	if err != nil {
		t.Fatalf("mainMenuView() error = %v", err)
	}
	if !strings.Contains(text, "Ключевых слов: 1") {
		t.Errorf("text = %q, want keyword count 1", text)
	}
	if !strings.Contains(text, "1 из 2") {
		t.Errorf("text = %q, want sources 1 of 2", text)
	}
	if len(kb.InlineKeyboard) != 3 {
		t.Fatalf("main menu has %d rows, want 3 (keywords, sources, close)", len(kb.InlineKeyboard))
	}
	if kb.InlineKeyboard[0][0].CallbackData != cbKeywords {
		t.Errorf("first button callback = %q, want %q", kb.InlineKeyboard[0][0].CallbackData, cbKeywords)
	}
}

func TestMainMenuViewShowsTopicSuffix(t *testing.T) {
	b, _ := testBot(t)
	text, _, err := b.mainMenuView(context.Background(), 1, 42)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "тема 42") {
		t.Errorf("text = %q, want topic suffix", text)
	}
}

func TestKeywordsMenuViewEmpty(t *testing.T) {
	b, _ := testBot(t)
	text, kb, err := b.keywordsMenuView(context.Background(), 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "пока нет") {
		t.Errorf("text = %q, want empty-state message", text)
	}
	// Only "add" and "back" rows when there are no keywords.
	if len(kb.InlineKeyboard) != 2 {
		t.Fatalf("got %d rows, want 2", len(kb.InlineKeyboard))
	}
}

func TestKeywordsMenuViewListsDeleteButtons(t *testing.T) {
	b, store := testBot(t)
	ctx := context.Background()
	_ = store.AddKeyword(ctx, 1, 0, "nginx")
	_ = store.AddKeyword(ctx, 1, 0, "iptables")

	_, kb, err := b.keywordsMenuView(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	// 2 keyword rows + add row + back row.
	if len(kb.InlineKeyboard) != 4 {
		t.Fatalf("got %d rows, want 4", len(kb.InlineKeyboard))
	}
	if kb.InlineKeyboard[0][0].CallbackData != cbKeywordDel+"0" {
		t.Errorf("first delete button callback = %q, want %q", kb.InlineKeyboard[0][0].CallbackData, cbKeywordDel+"0")
	}
	if kb.InlineKeyboard[1][0].CallbackData != cbKeywordDel+"1" {
		t.Errorf("second delete button callback = %q, want %q", kb.InlineKeyboard[1][0].CallbackData, cbKeywordDel+"1")
	}
}

func TestKeywordsMenuViewTruncatesLongLists(t *testing.T) {
	b, store := testBot(t)
	ctx := context.Background()
	for i := range maxKeywordButtons + 5 {
		_ = store.AddKeyword(ctx, 1, 0, "kw"+string(rune('a'+i%26))+string(rune('0'+i/26)))
	}

	text, kb, err := b.keywordsMenuView(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	// maxKeywordButtons delete rows + add row + back row.
	if len(kb.InlineKeyboard) != maxKeywordButtons+2 {
		t.Fatalf("got %d rows, want %d", len(kb.InlineKeyboard), maxKeywordButtons+2)
	}
	if !strings.Contains(text, "показаны первые") {
		t.Errorf("text should note truncation, got %q", text)
	}
}

func TestSourcesMenuViewMarksEnabled(t *testing.T) {
	b, store := testBot(t)
	ctx := context.Background()
	_ = store.AddSource(ctx, 1, 0, "nvd")

	_, kb, err := b.sourcesMenuView(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	// 2 sources (alphabetical: fstec, nvd) + back row.
	if len(kb.InlineKeyboard) != 3 {
		t.Fatalf("got %d rows, want 3", len(kb.InlineKeyboard))
	}
	if !strings.HasPrefix(kb.InlineKeyboard[0][0].Text, "⬜") {
		t.Errorf("fstec button = %q, want disabled mark", kb.InlineKeyboard[0][0].Text)
	}
	if !strings.HasPrefix(kb.InlineKeyboard[1][0].Text, "✅") {
		t.Errorf("nvd button = %q, want enabled mark", kb.InlineKeyboard[1][0].Text)
	}
	if kb.InlineKeyboard[1][0].CallbackData != cbSourceTog+"nvd" {
		t.Errorf("nvd callback = %q, want %q", kb.InlineKeyboard[1][0].CallbackData, cbSourceTog+"nvd")
	}
}

func TestTopicSuffix(t *testing.T) {
	if got := topicSuffix(0); got != "" {
		t.Errorf("topicSuffix(0) = %q, want empty", got)
	}
	if got := topicSuffix(7); got != " (тема 7)" {
		t.Errorf("topicSuffix(7) = %q, want \" (тема 7)\"", got)
	}
}
