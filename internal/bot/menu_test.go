package bot

import (
	"context"
	"log/slog"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/alexereshkin/cvegochibot/internal/models"
	"github.com/alexereshkin/cvegochibot/internal/sources"
)

// fakeBlock is one topic's in-memory stand-in for a models.Block row plus
// its block_keywords.
type fakeBlock struct {
	keywords          []string
	minSeverity       models.SeverityLevel
	instantDisabled   bool
	digestEnabled     bool
	digestMinSeverity models.SeverityLevel
	blacklist         []string
}

// fakeDigestSetting is one topic's in-memory stand-in for scope_settings'
// digest_enabled/digest_min_severity columns.
type fakeDigestSetting struct {
	enabled bool
	level   models.SeverityLevel
}

// fakeStore is a minimal in-memory Store for testing menu rendering without
// a real SQLite database.
type fakeStore struct {
	keywords           map[int]map[string]bool       // topicID -> keyword -> present
	sources            map[int]map[string]bool       // topicID -> source -> enabled
	searchResults      []models.LookbackResult       // canned response for SearchVulnerabilities
	searchErr          error                         // canned error for SearchVulnerabilities, if set
	lastSearchKeywords []string                      // keywords SearchVulnerabilities was last called with
	lastRun            map[string]time.Time          // source -> canned response for ProviderLastRun
	threatProfiles     map[int]string                // topicID -> saved description
	threatProfileErr   error                         // canned error for GetThreatProfile, if set
	severities         map[int]models.SeverityLevel  // topicID -> default-set instant threshold
	setSeverityErr     error                         // canned error for SetScopeSeverity, if set
	instantDisabled    map[int]bool                  // topicID -> default-set instant on/off switch
	setInstantErr      error                         // canned error for SetScopeInstantDisabled, if set
	digestSeverities   map[int]fakeDigestSetting     // topicID -> default-set digest threshold
	blocks             map[int]map[string]*fakeBlock // topicID -> block name -> block
	blacklist          map[int]map[string]bool       // topicID -> phrase -> present
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		keywords:         make(map[int]map[string]bool),
		sources:          make(map[int]map[string]bool),
		threatProfiles:   make(map[int]string),
		severities:       make(map[int]models.SeverityLevel),
		instantDisabled:  make(map[int]bool),
		digestSeverities: make(map[int]fakeDigestSetting),
		blocks:           make(map[int]map[string]*fakeBlock),
		blacklist:        make(map[int]map[string]bool),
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

func (f *fakeStore) SearchVulnerabilities(_ context.Context, _ int64, _ int, keywords []string) ([]models.LookbackResult, error) {
	f.lastSearchKeywords = keywords
	if f.searchErr != nil {
		return nil, f.searchErr
	}
	return f.searchResults, nil
}

func (f *fakeStore) AddBlacklist(_ context.Context, _ int64, topicID int, phrase string) error {
	if f.blacklist[topicID] == nil {
		f.blacklist[topicID] = make(map[string]bool)
	}
	f.blacklist[topicID][phrase] = true
	return nil
}

func (f *fakeStore) RemoveBlacklist(_ context.Context, _ int64, topicID int, phrase string) (bool, error) {
	if !f.blacklist[topicID][phrase] {
		return false, nil
	}
	delete(f.blacklist[topicID], phrase)
	return true, nil
}

func (f *fakeStore) ListBlacklist(_ context.Context, _ int64, topicID int) ([]string, error) {
	out := make([]string, 0, len(f.blacklist[topicID]))
	for p := range f.blacklist[topicID] {
		out = append(out, p)
	}
	sort.Strings(out)
	return out, nil
}

func (f *fakeStore) ProviderLastRun(_ context.Context, source string) (time.Time, bool, error) {
	t, ok := f.lastRun[source]
	return t, ok, nil
}

func (f *fakeStore) GetThreatProfile(_ context.Context, _ int64, topicID int) (string, bool, error) {
	if f.threatProfileErr != nil {
		return "", false, f.threatProfileErr
	}
	desc, ok := f.threatProfiles[topicID]
	return desc, ok, nil
}

func (f *fakeStore) SetThreatProfile(_ context.Context, _ int64, topicID int, description string) error {
	f.threatProfiles[topicID] = description
	return nil
}

func (f *fakeStore) DeleteThreatProfile(_ context.Context, _ int64, topicID int) (bool, error) {
	_, ok := f.threatProfiles[topicID]
	delete(f.threatProfiles, topicID)
	return ok, nil
}

func (f *fakeStore) GetScopeSeverity(_ context.Context, _ int64, topicID int) (models.SeverityLevel, error) {
	return f.severities[topicID], nil
}

func (f *fakeStore) SetScopeSeverity(_ context.Context, _ int64, topicID int, level models.SeverityLevel) error {
	if f.setSeverityErr != nil {
		return f.setSeverityErr
	}
	f.severities[topicID] = level
	return nil
}

func (f *fakeStore) GetScopeInstantDisabled(_ context.Context, _ int64, topicID int) (bool, error) {
	return f.instantDisabled[topicID], nil
}

func (f *fakeStore) SetScopeInstantDisabled(_ context.Context, _ int64, topicID int, disabled bool) error {
	if f.setInstantErr != nil {
		return f.setInstantErr
	}
	f.instantDisabled[topicID] = disabled
	return nil
}

func (f *fakeStore) GetScopeDigestSeverity(_ context.Context, _ int64, topicID int) (bool, models.SeverityLevel, error) {
	s := f.digestSeverities[topicID]
	return s.enabled, s.level, nil
}

func (f *fakeStore) SetScopeDigestSeverity(_ context.Context, _ int64, topicID int, enabled bool, level models.SeverityLevel) error {
	f.digestSeverities[topicID] = fakeDigestSetting{enabled: enabled, level: level}
	return nil
}

func (f *fakeStore) AddBlock(_ context.Context, _ int64, topicID int, name string) error {
	if f.blocks[topicID] == nil {
		f.blocks[topicID] = make(map[string]*fakeBlock)
	}
	if _, exists := f.blocks[topicID][name]; exists {
		return models.ErrBlockExists
	}
	f.blocks[topicID][name] = &fakeBlock{}
	return nil
}

func (f *fakeStore) DeleteBlock(_ context.Context, _ int64, topicID int, name string) (bool, error) {
	if _, ok := f.blocks[topicID][name]; !ok {
		return false, nil
	}
	delete(f.blocks[topicID], name)
	return true, nil
}

func (f *fakeStore) ClearScope(_ context.Context, _ int64, topicID int) error {
	delete(f.keywords, topicID)
	delete(f.sources, topicID)
	delete(f.severities, topicID)
	delete(f.instantDisabled, topicID)
	delete(f.digestSeverities, topicID)
	delete(f.blocks, topicID)
	delete(f.blacklist, topicID)
	return nil
}

func (f *fakeStore) SetBlockSeverity(_ context.Context, _ int64, topicID int, name string, level models.SeverityLevel) (bool, error) {
	blk, ok := f.blocks[topicID][name]
	if !ok {
		return false, nil
	}
	blk.minSeverity = level
	return true, nil
}

func (f *fakeStore) SetBlockInstantDisabled(_ context.Context, _ int64, topicID int, name string, disabled bool) (bool, error) {
	blk, ok := f.blocks[topicID][name]
	if !ok {
		return false, nil
	}
	blk.instantDisabled = disabled
	return true, nil
}

func (f *fakeStore) AddBlockBlacklist(_ context.Context, _ int64, topicID int, name, phrase string) (bool, error) {
	blk, ok := f.blocks[topicID][name]
	if !ok {
		return false, nil
	}
	for _, t := range blk.blacklist {
		if t == phrase {
			return true, nil
		}
	}
	blk.blacklist = append(blk.blacklist, phrase)
	return true, nil
}

func (f *fakeStore) RemoveBlockBlacklist(_ context.Context, _ int64, topicID int, name, phrase string) (bool, error) {
	blk, ok := f.blocks[topicID][name]
	if !ok {
		return false, nil
	}
	for i, t := range blk.blacklist {
		if t == phrase {
			blk.blacklist = append(blk.blacklist[:i], blk.blacklist[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeStore) SetBlockDigestSeverity(_ context.Context, _ int64, topicID int, name string, enabled bool, level models.SeverityLevel) (bool, error) {
	blk, ok := f.blocks[topicID][name]
	if !ok {
		return false, nil
	}
	blk.digestEnabled = enabled
	blk.digestMinSeverity = level
	return true, nil
}

func (f *fakeStore) AddBlockKeyword(_ context.Context, _ int64, topicID int, name, keyword string) (bool, error) {
	blk, ok := f.blocks[topicID][name]
	if !ok {
		return false, nil
	}
	for _, kw := range blk.keywords {
		if kw == keyword {
			return true, nil
		}
	}
	blk.keywords = append(blk.keywords, keyword)
	return true, nil
}

func (f *fakeStore) RemoveBlockKeyword(_ context.Context, _ int64, topicID int, name, keyword string) (bool, error) {
	blk, ok := f.blocks[topicID][name]
	if !ok {
		return false, nil
	}
	for i, kw := range blk.keywords {
		if kw == keyword {
			blk.keywords = append(blk.keywords[:i], blk.keywords[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeStore) ListBlocks(_ context.Context, _ int64, topicID int) ([]models.Block, error) {
	names := make([]string, 0, len(f.blocks[topicID]))
	for name := range f.blocks[topicID] {
		names = append(names, name)
	}
	sort.Strings(names)

	out := make([]models.Block, 0, len(names))
	for _, name := range names {
		blk := f.blocks[topicID][name]
		kws := append([]string(nil), blk.keywords...)
		sort.Strings(kws)
		blacklist := append([]string(nil), blk.blacklist...)
		sort.Strings(blacklist)
		out = append(out, models.Block{
			Name:              name,
			Keywords:          kws,
			MinSeverity:       blk.minSeverity,
			InstantDisabled:   blk.instantDisabled,
			DigestEnabled:     blk.digestEnabled,
			DigestMinSeverity: blk.digestMinSeverity,
			Blacklist:         blacklist,
		})
	}
	return out, nil
}

func testBot(t *testing.T) (*Bot, *fakeStore) {
	t.Helper()
	store := newFakeStore()
	registry := sources.NewRegistry(stubProvider("nvd"), stubProvider("fstec"))
	return &Bot{
		store:      store,
		registry:   registry,
		logger:     slog.New(slog.DiscardHandler),
		pending:    make(map[pendingKey]pendingState),
		tmKeywords: make(map[scopeKey]tmKeywordsEntry),
	}, store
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
	if len(kb.InlineKeyboard) != 6 {
		t.Fatalf("main menu has %d rows, want 6 (keywords, sources, severity, blocks, blacklist, close)", len(kb.InlineKeyboard))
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
