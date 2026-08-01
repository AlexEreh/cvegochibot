package bot

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/alexereshkin/cvegochibot/internal/models"
	"github.com/alexereshkin/cvegochibot/internal/threatmodel"
)

func TestDecideThreatModelAction(t *testing.T) {
	tests := []struct {
		name       string
		hasProfile bool
		configured bool
		want       threatModelAction
	}{
		{"profile exists, LLM configured", true, true, actionShowProfile},
		{"profile exists, LLM not configured — the bug this fixes: a saved profile from a previous run must stay reachable", true, false, actionShowProfile},
		{"no profile, LLM configured — offer to create one", false, true, actionPromptNew},
		{"no profile, LLM not configured — nothing to show or create", false, false, actionNotConfigured},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := decideThreatModelAction(tt.hasProfile, tt.configured); got != tt.want {
				t.Errorf("decideThreatModelAction(%v, %v) = %v, want %v", tt.hasProfile, tt.configured, got, tt.want)
			}
		})
	}
}

func TestThreatModelMenuViewShowsTruncatedDescription(t *testing.T) {
	text, kb := threatModelMenuView(strings.Repeat("a", 500), true)
	if !strings.Contains(text, strings.Repeat("a", 300)+"…") {
		t.Errorf("text = %q, want a 300-char truncated description", text)
	}
	if len(kb.InlineKeyboard) != 5 {
		t.Fatalf("got %d rows, want 5 (regenerate, edit, chains, delete, close)", len(kb.InlineKeyboard))
	}
	if kb.InlineKeyboard[0][0].CallbackData != cbThreatModelRegen {
		t.Errorf("first button callback = %q, want %q", kb.InlineKeyboard[0][0].CallbackData, cbThreatModelRegen)
	}
}

func TestThreatModelMenuViewEscapesHTML(t *testing.T) {
	text, _ := threatModelMenuView("<script>alert(1)</script>", true)
	if strings.Contains(text, "<script>") {
		t.Errorf("text = %q, want the description HTML-escaped", text)
	}
}

func TestThreatModelMenuViewOmitsGenerationButtonsWhenNotConfigured(t *testing.T) {
	text, kb := threatModelMenuView("some saved profile", false)
	if !strings.Contains(text, "не настроена") {
		t.Errorf("text = %q, want a note that generation isn't configured", text)
	}
	if !strings.Contains(text, "some saved profile") {
		t.Errorf("text = %q, want the saved profile still shown", text)
	}
	// Only delete + close remain — regenerate/edit need the LLM.
	if len(kb.InlineKeyboard) != 2 {
		t.Fatalf("got %d rows, want 2 (delete, close)", len(kb.InlineKeyboard))
	}
	for _, row := range kb.InlineKeyboard {
		for _, btn := range row {
			if btn.CallbackData == cbThreatModelRegen || btn.CallbackData == cbThreatModelStart {
				t.Errorf("did not expect a generation button (%q) when not configured", btn.CallbackData)
			}
		}
	}
	if kb.InlineKeyboard[0][0].CallbackData != cbThreatModelDelete {
		t.Errorf("first button callback = %q, want %q", kb.InlineKeyboard[0][0].CallbackData, cbThreatModelDelete)
	}
	if kb.InlineKeyboard[1][0].CallbackData != cbThreatModelClose {
		t.Errorf("second button callback = %q, want %q", kb.InlineKeyboard[1][0].CallbackData, cbThreatModelClose)
	}
}

func TestRenderThreatModelResultIncludesAddButtonWhenKeywordsPresent(t *testing.T) {
	text, kb := renderThreatModelResult(&threatmodel.Result{
		IntruderModel: "Внешний нарушитель...",
		ThreatModel:   "1. Эксплуатация nginx...",
		Keywords:      []string{"nginx", "postgresql"},
	})

	if !strings.Contains(text, "Внешний нарушитель") || !strings.Contains(text, "Эксплуатация nginx") {
		t.Errorf("text = %q, want both model sections", text)
	}
	if !strings.Contains(text, "nginx, postgresql") {
		t.Errorf("text = %q, want the keyword list", text)
	}

	var hasAddButton bool
	for _, row := range kb.InlineKeyboard {
		for _, btn := range row {
			if btn.CallbackData == cbThreatModelAddKw {
				hasAddButton = true
			}
		}
	}
	if !hasAddButton {
		t.Error("expected an 'add as keywords' button when keywords are present")
	}
}

func TestRenderThreatModelResultOmitsAddButtonWhenNoKeywords(t *testing.T) {
	_, kb := renderThreatModelResult(&threatmodel.Result{
		IntruderModel: "x",
		ThreatModel:   "y",
		Keywords:      nil,
	})

	for _, row := range kb.InlineKeyboard {
		for _, btn := range row {
			if btn.CallbackData == cbThreatModelAddKw {
				t.Error("did not expect an 'add as keywords' button when there are no keywords")
			}
		}
	}
}

func TestRenderThreatModelResultEscapesHTML(t *testing.T) {
	text, _ := renderThreatModelResult(&threatmodel.Result{
		IntruderModel: "<b>injected</b>",
		ThreatModel:   "y",
	})
	if strings.Contains(text, "<b>injected</b>") {
		t.Errorf("text = %q, want the model text HTML-escaped", text)
	}
}

func TestThreatModelKeywordsCacheRoundTrip(t *testing.T) {
	b, _ := testBot(t)

	if _, ok := b.takeThreatModelKeywords(1, 0); ok {
		t.Fatal("expected no cached keywords before caching any")
	}

	b.cacheThreatModelKeywords(1, 0, []string{"nginx", "postgresql"})

	got, ok := b.takeThreatModelKeywords(1, 0)
	if !ok {
		t.Fatal("expected cached keywords after cacheThreatModelKeywords")
	}
	if len(got) != 2 || got[0] != "nginx" || got[1] != "postgresql" {
		t.Errorf("got %v, want [nginx postgresql]", got)
	}

	// takeThreatModelKeywords consumes the entry.
	if _, ok := b.takeThreatModelKeywords(1, 0); ok {
		t.Error("takeThreatModelKeywords should consume the cached entry")
	}
}

func TestThreatModelKeywordsCacheIsScopedByChatAndTopic(t *testing.T) {
	b, _ := testBot(t)
	b.cacheThreatModelKeywords(1, 0, []string{"nginx"})

	if _, ok := b.takeThreatModelKeywords(2, 0); ok {
		t.Error("a different chat should not see another chat's cached keywords")
	}
	if _, ok := b.takeThreatModelKeywords(1, 5); ok {
		t.Error("a different topic should not see another topic's cached keywords")
	}
}

func TestThreatModelKeywordsCacheExpires(t *testing.T) {
	b, _ := testBot(t)
	b.tmKeywordsMu.Lock()
	b.tmKeywords[scopeKey{chatID: 1, topicID: 0}] = tmKeywordsEntry{
		keywords:  []string{"nginx"},
		expiresAt: time.Now().Add(-time.Minute),
	}
	b.tmKeywordsMu.Unlock()

	if _, ok := b.takeThreatModelKeywords(1, 0); ok {
		t.Error("expired cached keywords should not be returned")
	}
}

func TestThreatModelKeywordsCacheRejectsEmptyKeywordList(t *testing.T) {
	b, _ := testBot(t)
	b.cacheThreatModelKeywords(1, 0, nil)

	if _, ok := b.takeThreatModelKeywords(1, 0); ok {
		t.Error("expected an empty keyword list to not be usable via the confirm button")
	}
}

func TestChainCandidatesConvertsSearchResults(t *testing.T) {
	b, store := testBot(t)
	ctx := context.Background()
	_ = store.AddKeyword(ctx, 1, 0, "nginx")
	store.searchResults = []models.LookbackResult{
		{GroupKey: "CVE-2024-0001", Title: "nginx issue", URL: "https://example.com/1", Description: "nginx issue full text"},
		{GroupKey: "CVE-2024-0002", Title: "postgresql issue", URL: "https://example.com/2", Description: "postgresql issue full text"},
	}

	candidates, byKey, err := b.chainCandidates(ctx, 1, 0)
	if err != nil {
		t.Fatalf("chainCandidates() error = %v", err)
	}
	if len(candidates) != 2 {
		t.Fatalf("got %d candidates, want 2", len(candidates))
	}
	if candidates[0].GroupKey != "CVE-2024-0001" || candidates[0].Title != "nginx issue" || candidates[0].Description != "nginx issue full text" {
		t.Errorf("candidates[0] = %+v, unexpected", candidates[0])
	}
	if len(byKey) != 2 || byKey["CVE-2024-0001"].URL != "https://example.com/1" {
		t.Errorf("byKey = %+v, want both entries with their URLs preserved for later rendering", byKey)
	}
}

func TestChainCandidatesReturnsNilWithoutSearchingWhenNoKeywordsConfigured(t *testing.T) {
	b, store := testBot(t)
	ctx := context.Background()
	store.searchResults = []models.LookbackResult{{GroupKey: "CVE-2024-0001"}}

	candidates, byKey, err := b.chainCandidates(ctx, 1, 0)
	if err != nil {
		t.Fatalf("chainCandidates() error = %v", err)
	}
	if len(candidates) != 0 || len(byKey) != 0 {
		t.Errorf("candidates=%v byKey=%v, want both empty when no keywords are configured", candidates, byKey)
	}
	if store.lastSearchKeywords != nil {
		t.Error("SearchVulnerabilities should not be called at all when the scope has no keywords")
	}
}

// TestChainCandidatesPropagatesSearchError closes a real coverage gap an
// adversarial review found: SearchVulnerabilities erroring inside
// chainCandidates was structurally untestable before fakeStore gained
// searchErr — this is generateAttackChains' actionChainsDataError path's
// actual data source, verified independently of the pure decision
// function it feeds.
func TestChainCandidatesPropagatesSearchError(t *testing.T) {
	b, store := testBot(t)
	ctx := context.Background()
	_ = store.AddKeyword(ctx, 1, 0, "nginx")
	wantErr := errors.New("db connection dropped")
	store.searchErr = wantErr

	_, _, err := b.chainCandidates(ctx, 1, 0)
	if !errors.Is(err, wantErr) {
		t.Errorf("chainCandidates() error = %v, want %v", err, wantErr)
	}
}

func TestDecideChainsProfileOutcome(t *testing.T) {
	tests := []struct {
		name      string
		profileOK bool
		err       error
		want      chainsAction
	}{
		{"profile found, no error", true, nil, actionChainsProceed},
		{"no profile, no error", false, nil, actionChainsNoProfile},
		{"lookup error, even if ok happened to be true", true, errors.New("db error"), actionChainsNoProfile},
		{"lookup error and not ok", false, errors.New("db error"), actionChainsNoProfile},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := decideChainsProfileOutcome(tt.profileOK, tt.err); got != tt.want {
				t.Errorf("decideChainsProfileOutcome(%v, %v) = %v, want %v", tt.profileOK, tt.err, got, tt.want)
			}
		})
	}
}

func TestDecideChainsCandidatesOutcome(t *testing.T) {
	tests := []struct {
		name           string
		err            error
		candidateCount int
		want           chainsAction
	}{
		{"candidates found", nil, 3, actionChainsProceed},
		{"gathering error takes priority over count", errors.New("db error"), 3, actionChainsDataError},
		{"gathering error with zero count", errors.New("db error"), 0, actionChainsDataError},
		{"no error but zero candidates", nil, 0, actionChainsEmptyData},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := decideChainsCandidatesOutcome(tt.err, tt.candidateCount); got != tt.want {
				t.Errorf("decideChainsCandidatesOutcome(%v, %d) = %v, want %v", tt.err, tt.candidateCount, got, tt.want)
			}
		})
	}
}

func TestChainCandidatesCapsAtMaxFromScope(t *testing.T) {
	b, store := testBot(t)
	ctx := context.Background()
	_ = store.AddKeyword(ctx, 1, 0, "nginx")

	results := make([]models.LookbackResult, maxChainCandidatesFromScope+10)
	for i := range results {
		results[i] = models.LookbackResult{GroupKey: string(rune('a' + i%26))}
	}
	store.searchResults = results

	candidates, byKey, err := b.chainCandidates(ctx, 1, 0)
	if err != nil {
		t.Fatalf("chainCandidates() error = %v", err)
	}
	if len(candidates) != maxChainCandidatesFromScope {
		t.Errorf("got %d candidates, want capped at %d", len(candidates), maxChainCandidatesFromScope)
	}
	if len(byKey) > maxChainCandidatesFromScope {
		t.Errorf("byKey has %d entries, want capped at %d too", len(byKey), maxChainCandidatesFromScope)
	}
}

func TestRenderChainResultShowsNoneFoundMessageWhenEmpty(t *testing.T) {
	text, kb := renderChainResult(&threatmodel.ChainResult{}, nil)
	if !strings.Contains(text, threatModelChainsNoneFoundText) {
		t.Errorf("text = %q, want the none-found message", text)
	}
	if len(kb.InlineKeyboard) != 1 || kb.InlineKeyboard[0][0].CallbackData != cbThreatModelClose {
		t.Errorf("kb = %+v, want a single close button", kb.InlineKeyboard)
	}
}

func TestRenderChainResultRendersChainWithTraceableLinks(t *testing.T) {
	byKey := map[string]models.LookbackResult{
		"CVE-2024-0001": {GroupKey: "CVE-2024-0001", Title: "path traversal", URL: "https://example.com/1"},
		"CVE-2024-0002": {GroupKey: "CVE-2024-0002", Title: "insecure deserialization", URL: "https://example.com/2"},
	}
	result := &threatmodel.ChainResult{Chains: []threatmodel.Chain{
		{
			Title:             "Chained RCE",
			Summary:           "First read a config file, then deserialize it.",
			Impact:            "Удалённое выполнение кода",
			VulnerabilityKeys: []string{"CVE-2024-0001", "CVE-2024-0002"},
		},
	}}

	text, kb := renderChainResult(result, byKey)

	if !strings.Contains(text, "Chained RCE") || !strings.Contains(text, "First read a config file") {
		t.Errorf("text = %q, want the chain's title and summary", text)
	}
	if !strings.Contains(text, "Удалённое выполнение кода") {
		t.Errorf("text = %q, want the impact line", text)
	}
	if !strings.Contains(text, `href="https://example.com/1"`) || !strings.Contains(text, `href="https://example.com/2"`) {
		t.Errorf("text = %q, want both constituent vulnerabilities linked back to their source", text)
	}
	if !strings.Contains(text, "CVE-2024-0001") || !strings.Contains(text, "CVE-2024-0002") {
		t.Errorf("text = %q, want both GroupKeys visible for traceability", text)
	}
	if len(kb.InlineKeyboard) != 1 || kb.InlineKeyboard[0][0].CallbackData != cbThreatModelClose {
		t.Errorf("kb = %+v, want a single close button", kb.InlineKeyboard)
	}
}

func TestRenderChainResultEscapesHTML(t *testing.T) {
	result := &threatmodel.ChainResult{Chains: []threatmodel.Chain{
		{
			Title:             "<script>alert(1)</script>",
			Summary:           "<b>injected</b>",
			VulnerabilityKeys: []string{"CVE-2024-0001", "CVE-2024-0002"},
		},
	}}
	byKey := map[string]models.LookbackResult{
		"CVE-2024-0001": {GroupKey: "CVE-2024-0001", Title: "<i>evil title</i>"},
		"CVE-2024-0002": {GroupKey: "CVE-2024-0002", Title: "normal"},
	}

	text, _ := renderChainResult(result, byKey)
	if strings.Contains(text, "<script>") || strings.Contains(text, "<b>injected</b>") || strings.Contains(text, "<i>evil title</i>") {
		t.Errorf("text = %q, want all chain/vulnerability text HTML-escaped", text)
	}
}

// TestChainMemberLineFallsBackWhenMissingFromByKey covers a defensive edge
// case: VulnerabilityKeys is validated against the candidate set at
// generation time, but byKey and the chain result are looked up
// separately — if a key somehow isn't in byKey, rendering must still
// produce a sane (bare group key) line instead of an empty or malformed
// one.
func TestChainMemberLineFallsBackWhenMissingFromByKey(t *testing.T) {
	line := chainMemberLine("CVE-2024-9999", models.LookbackResult{})
	if !strings.Contains(line, "CVE-2024-9999") {
		t.Errorf("chainMemberLine() = %q, want the bare group key shown", line)
	}
	if strings.Contains(line, "href=") {
		t.Errorf("chainMemberLine() = %q, want no link when there's no URL", line)
	}
}

// TestRenderChainResultNeverProducesUnclosedHTMLTags is the regression
// test for a real bug an adversarial review found: renderChainResult used
// to truncate the fully-assembled HTML string by rune count, which could
// (and, with a long enough URL near the budget boundary, reliably did)
// cut in the middle of an <a href="..."> tag — producing malformed HTML
// Telegram's parse_mode=HTML rejects outright, leaving the chat stuck on
// the "generating..." placeholder forever with no visible error. Chains
// and members are now included only as whole, well-formed units, so open
// and close tag counts must always match no matter how large the input.
func TestRenderChainResultNeverProducesUnclosedHTMLTags(t *testing.T) {
	byKey := make(map[string]models.LookbackResult)
	keys := make([]string, 30)
	for i := range keys {
		key := fmt.Sprintf("CVE-2024-%05d", i)
		keys[i] = key
		byKey[key] = models.LookbackResult{
			GroupKey: key,
			Title:    strings.Repeat("t", 80),
			URL:      "https://bdu.fstec.ru/vul/2024-" + strings.Repeat("0", 40) + fmt.Sprintf("%05d", i),
		}
	}
	// 30 members per chain deliberately exceeds any real chain
	// (threatmodel.maxKeysPerChain=12) — renderChainBlock must defend
	// itself regardless of whether validateChains already capped this.
	chains := make([]threatmodel.Chain, 5)
	for i := range chains {
		chains[i] = threatmodel.Chain{
			Title:             strings.Repeat("x", 100),
			Summary:           strings.Repeat("y", 400),
			Impact:            strings.Repeat("z", 200),
			VulnerabilityKeys: keys,
		}
	}

	text, _ := renderChainResult(&threatmodel.ChainResult{Chains: chains}, byKey)

	openA := strings.Count(text, "<a ")
	closeA := strings.Count(text, "</a>")
	if openA != closeA {
		t.Fatalf("text has %d open <a> tags but %d close </a> tags — malformed HTML:\n%s", openA, closeA, text)
	}
	if openA == 0 {
		t.Error("expected at least one member link to survive — the test input has plenty of room for that")
	}
	if len([]rune(text)) > maxChainMessageRunes+200 { // small slack: the header of a block already in progress when the member loop stops is allowed to complete
		t.Errorf("rendered text is %d runes, want reasonably close to maxChainMessageRunes (%d)", len([]rune(text)), maxChainMessageRunes)
	}
}

func TestChainMemberLineShowsBlacklistedMarker(t *testing.T) {
	line := chainMemberLine("CVE-2024-0001", models.LookbackResult{GroupKey: "CVE-2024-0001", Title: "x", Blacklisted: true})
	if !strings.HasPrefix(line, "🚫") {
		t.Errorf("chainMemberLine() = %q, want it to start with the blacklist marker", line)
	}
}

func TestChainMemberLineShowsNotifiedMarker(t *testing.T) {
	line := chainMemberLine("CVE-2024-0001", models.LookbackResult{GroupKey: "CVE-2024-0001", Title: "x", Notified: true})
	if !strings.HasPrefix(line, "🔔") {
		t.Errorf("chainMemberLine() = %q, want it to start with the notified marker", line)
	}
}

func TestChainMemberLineBlacklistedTakesPriorityOverNotified(t *testing.T) {
	line := chainMemberLine("CVE-2024-0001", models.LookbackResult{GroupKey: "CVE-2024-0001", Title: "x", Blacklisted: true, Notified: true})
	if !strings.HasPrefix(line, "🚫") {
		t.Errorf("chainMemberLine() = %q, want blacklisted to take priority over notified, matching lookbackLine", line)
	}
}

func TestChainMemberLineOmitsLinkWhenURLIsImplausiblyLong(t *testing.T) {
	line := chainMemberLine("CVE-2024-0001", models.LookbackResult{
		GroupKey: "CVE-2024-0001",
		Title:    "x",
		URL:      "https://example.com/" + strings.Repeat("a", maxLinkedURLRunes+1),
	})
	if strings.Contains(line, "href=") {
		t.Errorf("chainMemberLine() = %q, want no link for an implausibly long URL", line)
	}
	if !strings.Contains(line, "CVE-2024-0001") {
		t.Errorf("chainMemberLine() = %q, want the group key still shown even without a link", line)
	}
}

func TestRenderChainResultTruncatesVeryLongOutput(t *testing.T) {
	byKey := map[string]models.LookbackResult{
		"CVE-2024-0001": {GroupKey: "CVE-2024-0001", Title: "a"},
		"CVE-2024-0002": {GroupKey: "CVE-2024-0002", Title: "b"},
	}
	chains := make([]threatmodel.Chain, 50)
	for i := range chains {
		chains[i] = threatmodel.Chain{
			Title:             strings.Repeat("x", 100),
			Summary:           strings.Repeat("y", 200),
			VulnerabilityKeys: []string{"CVE-2024-0001", "CVE-2024-0002"},
		}
	}

	text, _ := renderChainResult(&threatmodel.ChainResult{Chains: chains}, byKey)
	if len([]rune(text)) > maxChainMessageRunes+1 {
		t.Errorf("rendered text is %d runes, want capped near %d (Telegram's message limit)", len([]rune(text)), maxChainMessageRunes)
	}
}
