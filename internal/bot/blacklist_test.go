package bot

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestBlacklistListTextEmpty(t *testing.T) {
	text := blacklistListText(nil)
	if !strings.Contains(text, "пуст") {
		t.Errorf("text = %q, want an empty-state message", text)
	}
	if !strings.Contains(text, "Добавить — через /settings") {
		t.Errorf("text = %q, want a hint to add a term via /settings", text)
	}
}

func TestBlacklistListTextShowsTermsAndHints(t *testing.T) {
	text := blacklistListText([]string{"test build", "proof of concept"})
	if !strings.Contains(text, "test build") || !strings.Contains(text, "proof of concept") {
		t.Errorf("text = %q, want both terms listed", text)
	}
	if !strings.Contains(text, "Добавить, удалить — через /settings") {
		t.Errorf("text = %q, want a hint to add/remove terms via /settings", text)
	}
}

func TestBlacklistListTextEscapesHTML(t *testing.T) {
	text := blacklistListText([]string{"<script>alert(1)</script>"})
	if strings.Contains(text, "<script>") {
		t.Errorf("text = %q, want the term HTML-escaped", text)
	}
}

func TestBlacklistMenuViewEmpty(t *testing.T) {
	b, _ := testBot(t)
	text, kb, err := b.blacklistMenuView(context.Background(), 1, 0)
	if err != nil {
		t.Fatalf("blacklistMenuView() error = %v", err)
	}
	if !strings.Contains(text, "пуст") {
		t.Errorf("text = %q, want an empty-state message", text)
	}
	// Only "add" and "back" rows when there are no terms.
	if len(kb.InlineKeyboard) != 2 {
		t.Fatalf("got %d rows, want 2", len(kb.InlineKeyboard))
	}
}

func TestBlacklistMenuViewListsDeleteButtons(t *testing.T) {
	b, store := testBot(t)
	ctx := context.Background()
	_ = store.AddBlacklist(ctx, 1, 0, "test build")
	_ = store.AddBlacklist(ctx, 1, 0, "proof of concept")

	text, kb, err := b.blacklistMenuView(ctx, 1, 0)
	if err != nil {
		t.Fatalf("blacklistMenuView() error = %v", err)
	}
	if !strings.Contains(text, "Чёрный список") {
		t.Errorf("text = %q, want a blacklist heading", text)
	}
	// 2 term rows + add row + back row.
	if len(kb.InlineKeyboard) != 4 {
		t.Fatalf("got %d rows, want 4", len(kb.InlineKeyboard))
	}
	if kb.InlineKeyboard[0][0].CallbackData != cbBlacklistDel+"0" {
		t.Errorf("first delete callback = %q, want %q", kb.InlineKeyboard[0][0].CallbackData, cbBlacklistDel+"0")
	}
	if kb.InlineKeyboard[1][0].CallbackData != cbBlacklistDel+"1" {
		t.Errorf("second delete callback = %q, want %q", kb.InlineKeyboard[1][0].CallbackData, cbBlacklistDel+"1")
	}
	if kb.InlineKeyboard[2][0].CallbackData != cbBlacklistAdd {
		t.Errorf("add callback = %q, want %q", kb.InlineKeyboard[2][0].CallbackData, cbBlacklistAdd)
	}
	if kb.InlineKeyboard[3][0].CallbackData != cbMenu {
		t.Errorf("back callback = %q, want %q", kb.InlineKeyboard[3][0].CallbackData, cbMenu)
	}
}

func TestBlacklistMenuViewTruncatesLongLists(t *testing.T) {
	b, store := testBot(t)
	ctx := context.Background()
	for i := range maxBlacklistButtons + 5 {
		_ = store.AddBlacklist(ctx, 1, 0, fmt.Sprintf("term%d", i))
	}

	text, kb, err := b.blacklistMenuView(ctx, 1, 0)
	if err != nil {
		t.Fatalf("blacklistMenuView() error = %v", err)
	}
	if !strings.Contains(text, "показаны первые") {
		t.Errorf("text = %q, want a truncation note", text)
	}
	// maxBlacklistButtons term rows + add row + back row.
	if len(kb.InlineKeyboard) != maxBlacklistButtons+2 {
		t.Fatalf("got %d rows, want %d", len(kb.InlineKeyboard), maxBlacklistButtons+2)
	}
}

func TestAddBlacklistTerms(t *testing.T) {
	b, store := testBot(t)
	ctx := context.Background()

	added := b.addBlacklistTerms(ctx, 1, 0, []string{"test build", "proof of concept"})
	if len(added) != 2 {
		t.Fatalf("addBlacklistTerms() added %d terms, want 2", len(added))
	}

	terms, err := store.ListBlacklist(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(terms) != 2 {
		t.Errorf("ListBlacklist() = %v, want 2 terms stored", terms)
	}
}
