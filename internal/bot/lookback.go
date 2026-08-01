// /lookback: browse the full history of vulnerabilities matching this
// scope's keywords, across every source that ever reported one — including
// ones a live notification was deliberately never sent for (backlog a
// source had before the scope subscribed to it, see
// models.Scope.PredatesSubscription). Paginated with inline-keyboard
// buttons so a broad keyword doesn't dump dozens of messages into the chat.
package bot

import (
	"context"
	"fmt"
	"html"
	"strconv"
	"strings"

	"github.com/mymmrac/telego"
	th "github.com/mymmrac/telego/telegohandler"
	tu "github.com/mymmrac/telego/telegoutil"

	"github.com/alexereshkin/cvegochibot/internal/models"
)

const cbLookbackPage = "lb:"

// lookbackPageSize bounds how many results one page/message shows, so a
// broad keyword's history renders as a handful of short pages instead of
// one wall of text (or, if it were unpaginated messages, a flood of them).
const lookbackPageSize = 10

func (b *Bot) handleLookback(ctx *th.Context, m telego.Message) error {
	chatID, topicID := m.Chat.ID, topicIDOf(m)

	text, kb, err := b.lookbackPageView(ctx, chatID, topicID, 0)
	if err != nil {
		b.logger.Error("searching vulnerabilities", "chat_id", chatID, "error", err)
		b.reply(ctx, m, "⚠️ Не удалось выполнить поиск.")
		return nil
	}

	msg := tu.Message(tu.ID(chatID), text).
		WithParseMode(telego.ModeHTML).
		WithLinkPreviewOptions(&telego.LinkPreviewOptions{IsDisabled: true})
	if kb != nil {
		msg = msg.WithReplyMarkup(kb)
	}
	if topicID != 0 {
		msg = msg.WithMessageThreadID(topicID)
	}
	if _, err := ctx.Bot().SendMessage(ctx, msg); err != nil {
		b.logger.Error("sending lookback results", "chat_id", chatID, "error", err)
	}
	return nil
}

func (b *Bot) showLookbackPage(ctx context.Context, query telego.CallbackQuery, chatID int64, topicID, messageID int, pageStr string) {
	page, err := strconv.Atoi(pageStr)
	if err != nil {
		b.answerCallback(ctx, query.ID, "", false)
		return
	}

	text, kb, err := b.lookbackPageView(ctx, chatID, topicID, page)
	if err != nil {
		b.logger.Error("searching vulnerabilities", "chat_id", chatID, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось выполнить поиск.", true)
		return
	}
	b.editMenu(ctx, chatID, messageID, text, orEmptyKeyboard(kb))
	b.answerCallback(ctx, query.ID, "", false)
}

// orEmptyKeyboard substitutes an empty (but non-nil) keyboard for nil, so
// editMenu clears any pagination buttons left over from a page that had
// them when browsing to one (e.g. the last page reached via "Назад") that
// doesn't — editMenu's nil means "leave the existing keyboard alone".
func orEmptyKeyboard(kb *telego.InlineKeyboardMarkup) *telego.InlineKeyboardMarkup {
	if kb != nil {
		return kb
	}
	return &telego.InlineKeyboardMarkup{InlineKeyboard: [][]telego.InlineKeyboardButton{}}
}

// lookbackPageView renders one page of /lookback results as (text,
// keyboard). The keyboard is nil when there's nothing to paginate (zero or
// one page).
func (b *Bot) lookbackPageView(ctx context.Context, chatID int64, topicID, page int) (string, *telego.InlineKeyboardMarkup, error) {
	keywords, err := b.scopeSearchKeywords(ctx, chatID, topicID)
	if err != nil {
		return "", nil, err
	}
	if len(keywords) == 0 {
		return "Ключевые слова не настроены. Добавьте их через /settings.", nil, nil
	}

	results, err := b.store.SearchVulnerabilities(ctx, chatID, topicID, keywords)
	if err != nil {
		return "", nil, err
	}
	if len(results) == 0 {
		return b.emptyLookbackText(ctx, chatID, topicID), nil, nil
	}

	totalPages := (len(results) + lookbackPageSize - 1) / lookbackPageSize
	switch {
	case page < 0:
		page = 0
	case page >= totalPages:
		page = totalPages - 1
	}

	start := page * lookbackPageSize
	end := min(start+lookbackPageSize, len(results))

	var sb strings.Builder
	fmt.Fprintf(&sb, "🔎 Найдено по ключевым словам: <b>%d</b>\n", len(results))
	sb.WriteString("🔔 — уведомление уже приходило, 🚫 — в чёрном списке\n\n")
	for _, r := range results[start:end] {
		sb.WriteString(lookbackLine(r))
	}
	if totalPages > 1 {
		fmt.Fprintf(&sb, "\nСтраница %d из %d", page+1, totalPages)
	}

	var kb *telego.InlineKeyboardMarkup
	if totalPages > 1 {
		var row []telego.InlineKeyboardButton
		if page > 0 {
			row = append(row, tu.InlineKeyboardButton("◀ Назад").WithCallbackData(cbLookbackPage+strconv.Itoa(page-1)))
		}
		if page < totalPages-1 {
			row = append(row, tu.InlineKeyboardButton("Вперёд ▶").WithCallbackData(cbLookbackPage+strconv.Itoa(page+1)))
		}
		kb = tu.InlineKeyboard(row)
	}

	return sb.String(), kb, nil
}

// scopeSearchKeywords returns every keyword /lookback should search by: the
// scope's default (unblocked) set plus every block's keywords. A
// vulnerability that only matches through a block (not the default set)
// should still be findable — /lookback doesn't track or display which set
// would have matched (LookbackResult carries no MatchResult), it only needs
// the union of everything that could possibly match, exactly like the live
// scanner considers both when matching a scope (see models.Scope.Matches).
// Without this, a scope whose keywords live entirely in a block (no default
// keywords at all) would incorrectly report "not configured", and a scope
// with both would silently miss any result that only matches via a block.
func (b *Bot) scopeSearchKeywords(ctx context.Context, chatID int64, topicID int) ([]string, error) {
	keywords, err := b.store.ListKeywords(ctx, chatID, topicID)
	if err != nil {
		return nil, err
	}
	blocks, err := b.store.ListBlocks(ctx, chatID, topicID)
	if err != nil {
		return nil, err
	}
	if len(blocks) == 0 {
		return keywords, nil
	}

	all := make([]string, 0, len(keywords)+len(blocks)*2)
	all = append(all, keywords...)
	for _, blk := range blocks {
		all = append(all, blk.Keywords...)
	}
	return all, nil
}

// emptyLookbackText renders the "nothing found" message together with each
// enabled source's poll status, so a scope with no history yet can tell
// "sources haven't had a chance to run" and "a source is silently failing
// every attempt" (e.g. FSTEC without its TLS root CA, see README) apart from
// "they ran and genuinely found nothing" — a bare "nothing found" collapses
// all three into one indistinguishable message.
func (b *Bot) emptyLookbackText(ctx context.Context, chatID int64, topicID int) string {
	base := "🔎 По вашим ключевым словам пока ничего не найдено."

	names, err := b.store.ListSources(ctx, chatID, topicID)
	if err != nil || len(names) == 0 {
		return base
	}

	return base + "\n\nСтатус опроса включённых источников:\n" + b.providerStatusLines(ctx, names)
}

// lookbackLine renders one compact, single-line result: a marker for its
// blacklist/notified status, the ID as a link (avoiding a separate URL
// line, to keep pages short), its date, a truncated title, and the list of
// sources reporting it.
func lookbackLine(r models.LookbackResult) string {
	id := html.EscapeString(r.GroupKey)
	title := html.EscapeString(truncate(r.Title, 80))
	sources := html.EscapeString(strings.Join(displaySourceNames(r.Sources), ", "))
	date := ""
	if !r.Updated.IsZero() {
		date = " (" + r.Updated.Format("2006-01-02") + ")"
	}

	// Blacklisted takes priority over notified when showing why a match
	// never (or won't again) produce a notification — that's the more
	// actionable thing to know at a glance.
	marker := "•"
	switch {
	case r.Blacklisted:
		marker = "🚫"
	case r.Notified:
		marker = "🔔"
	}

	if r.URL != "" {
		return fmt.Sprintf("%s <a href=\"%s\">%s</a>%s — %s [%s]\n", marker, html.EscapeString(r.URL), id, date, title, sources)
	}
	return fmt.Sprintf("%s %s%s — %s [%s]\n", marker, id, date, title, sources)
}
