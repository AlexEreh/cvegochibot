package bot

import (
	"context"
	"fmt"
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

// TestBlocksListTextShowsBlockBlacklistCount is the regression test for a
// real gap an adversarial review found: /blocks and /status (both
// read-only "show the full config" commands, sharing this renderer) used
// to echo back every other per-block setting except the block's own
// blacklist, so an admin reviewing the config via text commands had no way
// to confirm a block-scoped suppression was actually in place.
func TestBlocksListTextShowsBlockBlacklistCount(t *testing.T) {
	text := blocksListText([]models.Block{
		{Name: "nginx-only", Blacklist: []string{"proof of concept", "test build"}},
	})
	if !strings.Contains(text, "чёрный список блока: 2") {
		t.Errorf("text = %q, want the block's own blacklist count shown", text)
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
	if got := severityButtonLabel(models.SeverityHigh, models.SeverityHigh, false); !strings.HasPrefix(got, "✅") {
		t.Errorf("severityButtonLabel() for the current level = %q, want a ✅ prefix", got)
	}
	if got := severityButtonLabel(models.SeverityHigh, models.SeverityLow, false); !strings.HasPrefix(got, "⬜") {
		t.Errorf("severityButtonLabel() for a non-current level = %q, want a ⬜ prefix", got)
	}
}

// TestSeverityButtonLabelDisabledSuppressesCheckmark mirrors
// digestSeverityButtonLabel's equivalent guard: no preset should show ✅
// while instant notifications are disabled, even for the level that would
// otherwise be "current" — that value is meaningless while off.
func TestSeverityButtonLabelDisabledSuppressesCheckmark(t *testing.T) {
	if got := severityButtonLabel(models.SeverityHigh, models.SeverityHigh, true); !strings.HasPrefix(got, "⬜") {
		t.Errorf("severityButtonLabel() for the current level while disabled = %q, want a ⬜ prefix", got)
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
	// 1 instant-off row + 5 instant rows + 1 digest-off row + 5 digest rows + 1 back row.
	wantRows := 2*len(severityLevels) + 3
	if len(kb.InlineKeyboard) != wantRows {
		t.Fatalf("got %d rows, want %d", len(kb.InlineKeyboard), wantRows)
	}
	// The High row (index 3 in severityLevels: Any, Low, Medium, High,
	// Critical) is offset by 1 for the instant-off row ahead of it.
	if !strings.HasPrefix(kb.InlineKeyboard[1+3][0].Text, "🔔 ✅") {
		t.Errorf("High button = %q, want a ✅ prefix", kb.InlineKeyboard[1+3][0].Text)
	}
	if !strings.HasPrefix(kb.InlineKeyboard[1+0][0].Text, "🔔 ⬜") {
		t.Errorf("Any button = %q, want a ⬜ prefix (not selected)", kb.InlineKeyboard[1+0][0].Text)
	}
}

func TestSeverityMenuViewDigestOffByDefault(t *testing.T) {
	b, _ := testBot(t)
	text, kb, err := b.severityMenuView(context.Background(), 1, 0)
	if err != nil {
		t.Fatalf("severityMenuView() error = %v", err)
	}
	if !strings.Contains(text, "Выключен") {
		t.Errorf("text = %q, want digest shown as disabled by default", text)
	}
	// Digest-off row is right after the instant-off row + 5 instant rows.
	offRow := kb.InlineKeyboard[1+len(severityLevels)]
	if !strings.Contains(offRow[0].Text, "✅") {
		t.Errorf("digest-off button = %q, want it marked current since digest hasn't been enabled", offRow[0].Text)
	}
	if offRow[0].CallbackData != cbSeverityDigestOff {
		t.Errorf("digest-off callback = %q, want %q", offRow[0].CallbackData, cbSeverityDigestOff)
	}
}

func TestSeverityMenuViewMarksCurrentDigestLevel(t *testing.T) {
	b, store := testBot(t)
	ctx := context.Background()
	_ = store.SetScopeDigestSeverity(ctx, 1, 0, true, models.SeverityMedium)

	text, kb, err := b.severityMenuView(ctx, 1, 0)
	if err != nil {
		t.Fatalf("severityMenuView() error = %v", err)
	}
	if !strings.Contains(text, "Средний") {
		t.Errorf("text = %q, want the current digest level mentioned", text)
	}
	// Digest rows start right after the instant-off row + 5 instant rows +
	// 1 digest-off row; Medium is index 2 within severityLevels (Any, Low,
	// Medium, High, Critical).
	mediumRow := kb.InlineKeyboard[1+len(severityLevels)+1+2]
	if !strings.Contains(mediumRow[0].Text, "✅") {
		t.Errorf("digest Medium button = %q, want it marked current", mediumRow[0].Text)
	}
	offRow := kb.InlineKeyboard[1+len(severityLevels)]
	if strings.Contains(offRow[0].Text, "✅") {
		t.Errorf("digest-off button = %q, should not be marked current once a level is enabled", offRow[0].Text)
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

	// 2 keyword-delete rows + add row + instant-off row + instant-severity
	// row + digest-off row + digest-severity row + blacklist row +
	// delete-block row + back row = 10.
	if len(kb.InlineKeyboard) != 10 {
		t.Fatalf("got %d rows, want 10", len(kb.InlineKeyboard))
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
	if kb.InlineKeyboard[3][0].CallbackData != cbBlockInstantOff+"2" {
		t.Errorf("instant-off callback = %q, want %q", kb.InlineKeyboard[3][0].CallbackData, cbBlockInstantOff+"2")
	}
	// Instant severity row: 5 buttons in one row.
	if len(kb.InlineKeyboard[4]) != len(severityLevels) {
		t.Fatalf("severity row has %d buttons, want %d", len(kb.InlineKeyboard[4]), len(severityLevels))
	}
	if kb.InlineKeyboard[5][0].CallbackData != cbBlockDigestOff+"2" {
		t.Errorf("digest-off callback = %q, want %q", kb.InlineKeyboard[5][0].CallbackData, cbBlockDigestOff+"2")
	}
	// Digest severity row: 5 buttons in one row.
	if len(kb.InlineKeyboard[6]) != len(severityLevels) {
		t.Fatalf("digest severity row has %d buttons, want %d", len(kb.InlineKeyboard[6]), len(severityLevels))
	}
	if kb.InlineKeyboard[7][0].CallbackData != cbBlockBl+"2" {
		t.Errorf("blacklist callback = %q, want %q", kb.InlineKeyboard[7][0].CallbackData, cbBlockBl+"2")
	}
	if kb.InlineKeyboard[8][0].CallbackData != cbBlockDel+"2" {
		t.Errorf("delete-block callback = %q, want %q", kb.InlineKeyboard[8][0].CallbackData, cbBlockDel+"2")
	}
	if kb.InlineKeyboard[9][0].CallbackData != cbBlocks {
		t.Errorf("back callback = %q, want %q", kb.InlineKeyboard[9][0].CallbackData, cbBlocks)
	}
}

func TestBlockDetailViewShowsDigestThreshold(t *testing.T) {
	blk := models.Block{Name: "critical-only", MinSeverity: models.SeverityCritical, DigestEnabled: true, DigestMinSeverity: models.SeverityLow}
	text, kb := blockDetailView(0, blk)

	if !strings.Contains(text, "Дайджест: Низкий") {
		t.Errorf("text = %q, want the digest threshold shown", text)
	}
	// digest-off row (index 1: add-kw row is 0 since no keywords means the
	// loop adds none, then instant-severity row is 2... let's just check
	// the off button isn't marked and a digest preset is.
	var offMarked, lowMarked bool
	for _, row := range kb.InlineKeyboard {
		for _, btn := range row {
			if btn.CallbackData == cbBlockDigestOff+"0" && strings.Contains(btn.Text, "✅") {
				offMarked = true
			}
			if btn.CallbackData == fmt.Sprintf("%s0:%d", cbBlockDigestSet, int(models.SeverityLow)) && strings.Contains(btn.Text, "✅") {
				lowMarked = true
			}
		}
	}
	if offMarked {
		t.Error("digest-off button should not be marked current when digest is enabled")
	}
	if !lowMarked {
		t.Error("digest Low button should be marked current")
	}
}

func TestBlockDetailViewEscapesHTML(t *testing.T) {
	blk := models.Block{Name: "<script>alert(1)</script>"}
	text, _ := blockDetailView(0, blk)
	if strings.Contains(text, "<script>") {
		t.Errorf("text = %q, want the block name HTML-escaped", text)
	}
}

func TestBlockDetailViewShowsInstantDisabled(t *testing.T) {
	blk := models.Block{Name: "digest-only", MinSeverity: models.SeverityLow, InstantDisabled: true}
	text, kb := blockDetailView(0, blk)

	if !strings.Contains(text, "Мгновенно: Выключены") {
		t.Errorf("text = %q, want the instant threshold shown as disabled", text)
	}

	var offMarked bool
	for _, row := range kb.InlineKeyboard {
		for _, btn := range row {
			if btn.CallbackData == cbBlockInstantOff+"0" && strings.Contains(btn.Text, "✅") {
				offMarked = true
			}
		}
	}
	if !offMarked {
		t.Error("instant-off button should be marked current when instant is disabled")
	}
}

func TestBlockDetailViewShowsBlacklistCount(t *testing.T) {
	blk := models.Block{Name: "b1", Blacklist: []string{"a", "b"}}
	_, kb := blockDetailView(3, blk)

	var found bool
	for _, row := range kb.InlineKeyboard {
		for _, btn := range row {
			if btn.CallbackData == cbBlockBl+"3" {
				found = true
				if !strings.Contains(btn.Text, "(2)") {
					t.Errorf("blacklist button text = %q, want it to show the count (2)", btn.Text)
				}
			}
		}
	}
	if !found {
		t.Error("expected a button routing to the block's own blacklist submenu")
	}
}

func TestInstantLabel(t *testing.T) {
	if got := instantLabel(true, models.SeverityCritical); got != "Выключены" {
		t.Errorf("instantLabel(true, ...) = %q, want %q", got, "Выключены")
	}
	if got := instantLabel(false, models.SeverityCritical); got != "Критический" {
		t.Errorf("instantLabel(false, SeverityCritical) = %q, want %q", got, "Критический")
	}
}

func TestInstantOffButtonLabel(t *testing.T) {
	if got := instantOffButtonLabel(true); !strings.HasPrefix(got, "✅") {
		t.Errorf("instantOffButtonLabel(true) = %q, want a ✅ prefix", got)
	}
	if got := instantOffButtonLabel(false); !strings.HasPrefix(got, "⬜") {
		t.Errorf("instantOffButtonLabel(false) = %q, want a ⬜ prefix", got)
	}
}

func TestBlockBlacklistMenuViewListsTermsWithDeleteButtons(t *testing.T) {
	blk := models.Block{Name: "b1", Blacklist: []string{"apache", "test build"}}
	text, kb := blockBlacklistMenuView(2, blk)

	if !strings.Contains(text, "b1") {
		t.Errorf("text = %q, want the block name mentioned", text)
	}
	// 2 term-delete rows + add row + back row.
	if len(kb.InlineKeyboard) != 4 {
		t.Fatalf("got %d rows, want 4", len(kb.InlineKeyboard))
	}
	if !strings.Contains(kb.InlineKeyboard[0][0].Text, "apache") || !strings.Contains(kb.InlineKeyboard[1][0].Text, "test build") {
		t.Errorf("delete buttons are missing the blacklist terms: %q, %q", kb.InlineKeyboard[0][0].Text, kb.InlineKeyboard[1][0].Text)
	}
	if kb.InlineKeyboard[0][0].CallbackData != fmt.Sprintf("%s2:0", cbBlockBlDel) {
		t.Errorf("first delete callback = %q, want %q", kb.InlineKeyboard[0][0].CallbackData, fmt.Sprintf("%s2:0", cbBlockBlDel))
	}
	if kb.InlineKeyboard[2][0].CallbackData != cbBlockBlAdd+"2" {
		t.Errorf("add callback = %q, want %q", kb.InlineKeyboard[2][0].CallbackData, cbBlockBlAdd+"2")
	}
	if kb.InlineKeyboard[3][0].CallbackData != cbBlockView+"2" {
		t.Errorf("back callback = %q, want it to return to the block detail view (%q)", kb.InlineKeyboard[3][0].CallbackData, cbBlockView+"2")
	}
}

func TestBlockBlacklistMenuViewTruncatesLongLists(t *testing.T) {
	terms := make([]string, maxBlockBlacklistButtons+5)
	for i := range terms {
		terms[i] = fmt.Sprintf("term%d", i)
	}
	blk := models.Block{Name: "b1", Blacklist: terms}

	text, kb := blockBlacklistMenuView(0, blk)
	if !strings.Contains(text, "показаны первые") {
		t.Errorf("text = %q, want a truncation note", text)
	}
	// maxBlockBlacklistButtons term rows + add row + back row.
	if len(kb.InlineKeyboard) != maxBlockBlacklistButtons+2 {
		t.Fatalf("got %d rows, want %d", len(kb.InlineKeyboard), maxBlockBlacklistButtons+2)
	}
}

func TestBlockBlacklistMenuViewEmptyState(t *testing.T) {
	blk := models.Block{Name: "b1"}
	text, kb := blockBlacklistMenuView(0, blk)
	if !strings.Contains(text, "пуст") {
		t.Errorf("text = %q, want an empty-state message", text)
	}
	// add row + back row only.
	if len(kb.InlineKeyboard) != 2 {
		t.Fatalf("got %d rows, want 2", len(kb.InlineKeyboard))
	}
}

func TestBlockBlacklistMenuViewEscapesHTML(t *testing.T) {
	blk := models.Block{Name: "<script>alert(1)</script>", Blacklist: []string{"<b>x</b>"}}
	text, _ := blockBlacklistMenuView(0, blk)
	if strings.Contains(text, "<script>") || strings.Contains(text, "<b>x</b>") {
		t.Errorf("text = %q, want block name and terms HTML-escaped", text)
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
