// /blacklist: per-scope terms that suppress a notification entirely — see
// models.Scope.Blacklist and Scope.Matches. A blacklisted vulnerability
// still shows up in /lookback (marked 🚫), it's only live notifications
// that are withheld. /blacklist itself is read-only; adding/removing terms
// is button-only via /settings — see the "--- /settings inline UI" section
// below.
package bot

import (
	"context"
	"fmt"
	"strconv"

	"github.com/mymmrac/telego"
	th "github.com/mymmrac/telego/telegohandler"
	tu "github.com/mymmrac/telego/telegoutil"

	"github.com/alexereshkin/cvegochibot/internal/textutil"
)

const (
	cbBlacklist    = "s:bl"
	cbBlacklistAdd = "s:bl:add"
	cbBlacklistDel = "s:bl:del:" // + index
)

// maxBlacklistButtons caps how many delete buttons the settings menu
// renders, matching keywordsMenuView's maxKeywordButtons.
const maxBlacklistButtons = 30

func (b *Bot) handleListBlacklist(ctx *th.Context, m telego.Message) error {
	chatID, topicID := m.Chat.ID, topicIDOf(m)
	terms, err := b.store.ListBlacklist(ctx, chatID, topicID)
	if err != nil {
		b.logger.Error("listing blacklist", "chat_id", chatID, "error", err)
		b.reply(ctx, m, "⚠️ Не удалось получить чёрный список.")
		return nil
	}
	b.reply(ctx, m, blacklistListText(terms))
	return nil
}

// blacklistListText renders /blacklist's reply and the /settings blacklist
// menu's header text.
func blacklistListText(terms []string) string {
	if len(terms) == 0 {
		return "Чёрный список пуст — уязвимости, содержащие эти слова/фразы, не будут уведомляться.\n\nДобавить — через /settings."
	}
	return "Чёрный список:\n" + bulletList(terms) + "\n\nДобавить, удалить — через /settings."
}

// addBlacklistTerms adds terms to the scope's blacklist, logging per-term
// failures, and returns only the terms actually added.
func (b *Bot) addBlacklistTerms(ctx context.Context, chatID int64, topicID int, terms []string) []string {
	var added []string
	for _, t := range terms {
		if err := b.store.AddBlacklist(ctx, chatID, topicID, t); err != nil {
			b.logger.Error("adding blacklist term", "chat_id", chatID, "term", t, "error", err)
			continue
		}
		added = append(added, t)
	}
	return added
}

// --- /settings inline UI: blacklist ---

func (b *Bot) blacklistMenuView(ctx context.Context, chatID int64, topicID int) (string, *telego.InlineKeyboardMarkup, error) {
	terms, err := b.store.ListBlacklist(ctx, chatID, topicID)
	if err != nil {
		return "", nil, err
	}

	text := "🚫 Чёрный список (нажмите, чтобы удалить) — уязвимости с этими словами/фразами не уведомляются:"
	if len(terms) == 0 {
		text = "🚫 Чёрный список пуст."
	}
	shown := terms
	if len(shown) > maxBlacklistButtons {
		shown = shown[:maxBlacklistButtons]
		text += fmt.Sprintf("\n\n(показаны первые %d из %d)", maxBlacklistButtons, len(terms))
	}

	rows := make([][]telego.InlineKeyboardButton, 0, len(shown)+2)
	for i, term := range shown {
		rows = append(rows, tu.InlineKeyboardRow(
			tu.InlineKeyboardButton("❌ "+term).WithCallbackData(cbBlacklistDel+strconv.Itoa(i)),
		))
	}
	rows = append(rows,
		tu.InlineKeyboardRow(tu.InlineKeyboardButton("➕ Добавить").WithCallbackData(cbBlacklistAdd)),
		tu.InlineKeyboardRow(tu.InlineKeyboardButton("⬅ Назад").WithCallbackData(cbMenu)),
	)

	return text, tu.InlineKeyboard(rows...), nil
}

func (b *Bot) refreshBlacklistMenu(ctx context.Context, chatID int64, topicID, messageID int) error {
	text, kb, err := b.blacklistMenuView(ctx, chatID, topicID)
	if err != nil {
		return err
	}
	b.editMenu(ctx, chatID, messageID, text, kb)
	return nil
}

func (b *Bot) showBlacklistMenu(ctx context.Context, query telego.CallbackQuery, chatID int64, topicID, messageID int) {
	if err := b.refreshBlacklistMenu(ctx, chatID, topicID, messageID); err != nil {
		b.logger.Error("building blacklist menu", "chat_id", chatID, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось загрузить меню.", true)
		return
	}
	b.answerCallback(ctx, query.ID, "", false)
}

func (b *Bot) startBlacklistAdd(ctx context.Context, query telego.CallbackQuery, chatID int64, topicID, messageID int) {
	b.setPending(pendingKey{chatID: chatID, topicID: topicID, userID: query.From.ID}, pendingBlacklistAdd)
	cancelKb := tu.InlineKeyboard(tu.InlineKeyboardRow(tu.InlineKeyboardButton("❌ Отмена").WithCallbackData(cbBlacklist)))
	b.editMenu(ctx, chatID, messageID,
		"✍️ Отправьте одно или несколько слов/фраз через пробел одним сообщением. Многословную фразу — в кавычках: \"proof of concept\".",
		cancelKb)
	b.answerCallback(ctx, query.ID, "", false)
}

func (b *Bot) handlePendingBlacklistAdd(ctx *th.Context, m telego.Message, key pendingKey) {
	terms := textutil.NormalizeWords(textutil.SplitPhrases(m.Text))
	if len(terms) == 0 {
		b.reply(ctx, m, "Не нашёл ни одного слова. Откройте /settings и попробуйте снова.")
		return
	}
	added := b.addBlacklistTerms(ctx, key.chatID, key.topicID, terms)
	if len(added) == 0 {
		b.reply(ctx, m, "⚠️ Не удалось добавить в чёрный список.")
		return
	}

	text, kb, err := b.blacklistMenuView(ctx, key.chatID, key.topicID)
	if err != nil {
		b.logger.Error("building blacklist menu", "chat_id", key.chatID, "error", err)
		b.reply(ctx, m, "✅ Добавлены в чёрный список:\n"+bulletList(added))
		return
	}
	reply := tu.Message(tu.ID(key.chatID), "✅ Добавлены в чёрный список:\n"+bulletList(added)+"\n\n"+text).
		WithParseMode(telego.ModeHTML).WithReplyMarkup(kb)
	if key.topicID != 0 {
		reply = reply.WithMessageThreadID(key.topicID)
	}
	if _, err := ctx.Bot().SendMessage(ctx, reply); err != nil {
		b.logger.Error("sending blacklist menu", "chat_id", key.chatID, "error", err)
	}
}

func (b *Bot) deleteBlacklistByIndex(ctx context.Context, query telego.CallbackQuery, chatID int64, topicID, messageID int, idxStr string) {
	idx, ok := parseIntSuffix(idxStr)
	if !ok {
		b.answerCallback(ctx, query.ID, "", false)
		return
	}

	terms, err := b.store.ListBlacklist(ctx, chatID, topicID)
	if err != nil {
		b.logger.Error("listing blacklist", "chat_id", chatID, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось удалить.", true)
		return
	}
	if idx < 0 || idx >= len(terms) {
		b.showBlacklistMenu(ctx, query, chatID, topicID, messageID)
		return
	}

	removed := terms[idx]
	if _, err := b.store.RemoveBlacklist(ctx, chatID, topicID, removed); err != nil {
		b.logger.Error("removing blacklist term", "chat_id", chatID, "term", removed, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось удалить.", true)
		return
	}

	text, kb, err := b.blacklistMenuView(ctx, chatID, topicID)
	if err != nil {
		b.logger.Error("building blacklist menu", "chat_id", chatID, "error", err)
		b.answerCallback(ctx, query.ID, "Удалено: "+removed, false)
		return
	}
	b.editMenu(ctx, chatID, messageID, text, kb)
	b.answerCallback(ctx, query.ID, "Удалено: "+removed, false)
}
