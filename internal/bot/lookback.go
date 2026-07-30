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
	keywords, err := b.store.ListKeywords(ctx, chatID, topicID)
	if err != nil {
		return "", nil, err
	}
	if len(keywords) == 0 {
		return "Ключевые слова не настроены. Добавьте их: /addkeyword nginx iptables nft", nil, nil
	}

	results, err := b.store.SearchVulnerabilities(ctx, keywords)
	if err != nil {
		return "", nil, err
	}
	if len(results) == 0 {
		return "🔎 По вашим ключевым словам пока ничего не найдено.", nil, nil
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
	fmt.Fprintf(&sb, "🔎 Найдено по ключевым словам: <b>%d</b>\n\n", len(results))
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

// lookbackLine renders one compact, single-line result: the ID as a link
// (avoiding a separate URL line, to keep pages short) plus a truncated
// title and the list of sources reporting it.
func lookbackLine(r models.LookbackResult) string {
	id := html.EscapeString(r.GroupKey)
	title := html.EscapeString(truncate(r.Title, 80))
	sources := html.EscapeString(strings.Join(r.Sources, ", "))

	if r.URL != "" {
		return fmt.Sprintf("• <a href=\"%s\">%s</a> — %s [%s]\n", html.EscapeString(r.URL), id, title, sources)
	}
	return fmt.Sprintf("• %s — %s [%s]\n", id, title, sources)
}
