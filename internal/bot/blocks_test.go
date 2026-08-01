package bot

import (
	"context"
	"strings"
	"testing"

	"github.com/alexereshkin/cvegochibot/internal/models"
)

func TestBlocksListTextEmpty(t *testing.T) {
	text := blocksListText(nil)
	if !strings.Contains(text, "не настроены") {
		t.Errorf("text = %q, want an empty-state message", text)
	}
	if !strings.Contains(text, "Создать — через /settings") {
		t.Errorf("text = %q, want a hint to create a block via /settings", text)
	}
}

func TestBlocksListTextShowsNameThresholdAndKeywords(t *testing.T) {
	text := blocksListText([]models.Block{
		{Name: "critical-only", Keywords: []string{"nginx", "postgresql"}, MinSeverity: models.SeverityCritical},
		{Name: "empty-block", MinSeverity: models.SeverityAny},
	})
	if !strings.Contains(text, "critical-only") || !strings.Contains(text, "Критический") {
		t.Errorf("text = %q, want the block name and its severity label", text)
	}
	if !strings.Contains(text, "nginx") || !strings.Contains(text, "postgresql") {
		t.Errorf("text = %q, want the block's keywords listed", text)
	}
	if !strings.Contains(text, "без ключевых слов") {
		t.Errorf("text = %q, want an empty-keywords note for empty-block", text)
	}
}

func TestBlocksListTextEscapesHTML(t *testing.T) {
	text := blocksListText([]models.Block{
		{Name: "<script>alert(1)</script>", Keywords: []string{"<b>x</b>"}},
	})
	if strings.Contains(text, "<script>") || strings.Contains(text, "<b>x</b>") {
		t.Errorf("text = %q, want block name and keywords HTML-escaped", text)
	}
}

func TestParseIntSuffix(t *testing.T) {
	if n, ok := parseIntSuffix("3"); !ok || n != 3 {
		t.Errorf("parseIntSuffix(%q) = (%d, %v), want (3, true)", "3", n, ok)
	}
	if _, ok := parseIntSuffix("not-a-number"); ok {
		t.Error("parseIntSuffix() expected ok=false for non-numeric input")
	}
	if _, ok := parseIntSuffix(""); ok {
		t.Error("parseIntSuffix() expected ok=false for empty input")
	}
}

func TestParseIntPair(t *testing.T) {
	a, b, ok := parseIntPair("2:5")
	if !ok || a != 2 || b != 5 {
		t.Errorf("parseIntPair(%q) = (%d, %d, %v), want (2, 5, true)", "2:5", a, b, ok)
	}
	if _, _, ok := parseIntPair("2"); ok {
		t.Error("parseIntPair() expected ok=false when there is no second part")
	}
	if _, _, ok := parseIntPair("x:5"); ok {
		t.Error("parseIntPair() expected ok=false for a non-numeric first part")
	}
	if _, _, ok := parseIntPair("2:x"); ok {
		t.Error("parseIntPair() expected ok=false for a non-numeric second part")
	}
}

func TestSeverityButtonLabel(t *testing.T) {
	if got := severityButtonLabel(models.SeverityHigh, models.SeverityHigh); !strings.HasPrefix(got, "✅") {
		t.Errorf("severityButtonLabel() for the current level = %q, want a ✅ prefix", got)
	}
	if got := severityButtonLabel(models.SeverityHigh, models.SeverityLow); !strings.HasPrefix(got, "⬜") {
		t.Errorf("severityButtonLabel() for a non-current level = %q, want a ⬜ prefix", got)
	}
}

func TestSeverityMenuViewMarksCurrentLevel(t *testing.T) {
	b, store := testBot(t)
	ctx := context.Background()
	_ = store.SetScopeSeverity(ctx, 1, 0, models.SeverityHigh)

	text, kb, err := b.severityMenuView(ctx, 1, 0)
	if err != nil {
		t.Fatalf("severityMenuView() error = %v", err)
	}
	if !strings.Contains(text, "Высокий") {
		t.Errorf("text = %q, want the current level mentioned", text)
	}
	if len(kb.InlineKeyboard) != len(severityLevels)+1 { // + back row
		t.Fatalf("got %d rows, want %d", len(kb.InlineKeyboard), len(severityLevels)+1)
	}
	// The High row (index 3 in severityLevels: Any, Low, Medium, High, Critical) must be marked.
	if !strings.HasPrefix(kb.InlineKeyboard[3][0].Text, "✅") {
		t.Errorf("High button = %q, want a ✅ prefix", kb.InlineKeyboard[3][0].Text)
	}
	if !strings.HasPrefix(kb.InlineKeyboard[0][0].Text, "⬜") {
		t.Errorf("Any button = %q, want a ⬜ prefix (not selected)", kb.InlineKeyboard[0][0].Text)
	}
}

func TestBlocksMenuViewListsBlocksWithSummary(t *testing.T) {
	b, store := testBot(t)
	ctx := context.Background()
	_ = store.AddBlock(ctx, 1, 0, "critical-only")
	_, _ = store.AddBlockKeyword(ctx, 1, 0, "critical-only", "nginx")
	_, _ = store.SetBlockSeverity(ctx, 1, 0, "critical-only", models.SeverityCritical)

	text, kb, err := b.blocksMenuView(ctx, 1, 0)
	if err != nil {
		t.Fatalf("blocksMenuView() error = %v", err)
	}
	if !strings.Contains(text, "Блоки") {
		t.Errorf("text = %q, want a blocks heading", text)
	}
	// One block row + "new block" row + "back" row.
	if len(kb.InlineKeyboard) != 3 {
		t.Fatalf("got %d rows, want 3", len(kb.InlineKeyboard))
	}
	if !strings.Contains(kb.InlineKeyboard[0][0].Text, "critical-only") {
		t.Errorf("first row = %q, want it to mention the block name", kb.InlineKeyboard[0][0].Text)
	}
	if kb.InlineKeyboard[0][0].CallbackData != cbBlockView+"0" {
		t.Errorf("first row callback = %q, want %q", kb.InlineKeyboard[0][0].CallbackData, cbBlockView+"0")
	}
}

func TestBlockDetailViewRendersKeywordsAndSeverityRow(t *testing.T) {
	blk := models.Block{Name: "critical-only", Keywords: []string{"nginx", "iptables"}, MinSeverity: models.SeverityCritical}
	text, kb := blockDetailView(2, blk)

	if !strings.Contains(text, "critical-only") || !strings.Contains(text, "Критический") {
		t.Errorf("text = %q, want the block name and severity", text)
	}

	// 2 keyword-delete rows + add row + 1 severity row + delete-block row + back row = 6.
	if len(kb.InlineKeyboard) != 6 {
		t.Fatalf("got %d rows, want 6", len(kb.InlineKeyboard))
	}
	if kb.InlineKeyboard[0][0].CallbackData != cbBlockKwDel+"2:0" {
		t.Errorf("first keyword delete callback = %q, want %q", kb.InlineKeyboard[0][0].CallbackData, cbBlockKwDel+"2:0")
	}
	if kb.InlineKeyboard[1][0].CallbackData != cbBlockKwDel+"2:1" {
		t.Errorf("second keyword delete callback = %q, want %q", kb.InlineKeyboard[1][0].CallbackData, cbBlockKwDel+"2:1")
	}
	if kb.InlineKeyboard[2][0].CallbackData != cbBlockKwAdd+"2" {
		t.Errorf("add-keyword callback = %q, want %q", kb.InlineKeyboard[2][0].CallbackData, cbBlockKwAdd+"2")
	}
	// Severity row: 5 buttons in one row.
	if len(kb.InlineKeyboard[3]) != len(severityLevels) {
		t.Fatalf("severity row has %d buttons, want %d", len(kb.InlineKeyboard[3]), len(severityLevels))
	}
	if kb.InlineKeyboard[4][0].CallbackData != cbBlockDel+"2" {
		t.Errorf("delete-block callback = %q, want %q", kb.InlineKeyboard[4][0].CallbackData, cbBlockDel+"2")
	}
	if kb.InlineKeyboard[5][0].CallbackData != cbBlocks {
		t.Errorf("back callback = %q, want %q", kb.InlineKeyboard[5][0].CallbackData, cbBlocks)
	}
}

func TestBlockDetailViewEscapesHTML(t *testing.T) {
	blk := models.Block{Name: "<script>alert(1)</script>"}
	text, _ := blockDetailView(0, blk)
	if strings.Contains(text, "<script>") {
		t.Errorf("text = %q, want the block name HTML-escaped", text)
	}
}

func TestBlockByIndex(t *testing.T) {
	b, store := testBot(t)
	ctx := context.Background()
	_ = store.AddBlock(ctx, 1, 0, "b1")

	blk, ok, err := b.blockByIndex(ctx, 1, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !ok || blk.Name != "b1" {
		t.Errorf("blockByIndex(0) = (%+v, %v), want b1", blk, ok)
	}

	_, ok, err = b.blockByIndex(ctx, 1, 0, 5)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Error("blockByIndex() with an out-of-range index should report ok=false, not error")
	}
}
