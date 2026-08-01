package bot

import (
	"strings"
	"testing"
	"time"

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
	if len(kb.InlineKeyboard) != 4 {
		t.Fatalf("got %d rows, want 4 (regenerate, edit, delete, close)", len(kb.InlineKeyboard))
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
