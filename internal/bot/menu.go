// Inline-keyboard settings menu: the only way to mutate a chat/topic's
// keywords, sources, severity threshold, blocks, and blacklist — every
// text-command equivalent (former /addkeyword, /delkeyword, /addsource,
// /delsource, etc.) has been removed in favor of this menu, so operators
// don't need to remember command syntax for anything that changes
// configuration. Callback data uses a small "s:..." protocol parsed by
// handleCallbackQuery; view* functions render the (text, keyboard) pair
// for a given menu screen.
package bot

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/mymmrac/telego"
	th "github.com/mymmrac/telego/telegohandler"
	tu "github.com/mymmrac/telego/telegoutil"

	"github.com/alexereshkin/cvegochibot/internal/textutil"
)

const (
	cbMenu       = "s:menu"
	cbClose      = "s:close"
	cbKeywords   = "s:kw"
	cbKeywordAdd = "s:kw:add"
	cbKeywordDel = "s:kw:del:" // + index
	cbSources    = "s:src"
	cbSourceTog  = "s:src:t:" // + source name
)

// maxKeywordButtons caps how many keyword-delete buttons a single menu
// screen renders, to keep the keyboard a reasonable size.
const maxKeywordButtons = 30

func (b *Bot) handleSettings(ctx *th.Context, m telego.Message) error {
	chatID, topicID := m.Chat.ID, topicIDOf(m)
	text, kb, err := b.mainMenuView(ctx, chatID, topicID)
	if err != nil {
		b.logger.Error("building settings menu", "chat_id", chatID, "error", err)
		b.reply(ctx, m, "⚠️ Не удалось открыть меню настроек.")
		return nil
	}

	msg := tu.Message(tu.ID(chatID), text).WithParseMode(telego.ModeHTML).WithReplyMarkup(kb)
	if topicID != 0 {
		msg = msg.WithMessageThreadID(topicID)
	}
	if _, err := ctx.Bot().SendMessage(ctx, msg); err != nil {
		b.logger.Error("sending settings menu", "chat_id", chatID, "error", err)
	}
	return nil
}

func (b *Bot) mainMenuView(ctx context.Context, chatID int64, topicID int) (string, *telego.InlineKeyboardMarkup, error) {
	keywords, err := b.store.ListKeywords(ctx, chatID, topicID)
	if err != nil {
		return "", nil, err
	}
	enabled, err := b.store.ListSources(ctx, chatID, topicID)
	if err != nil {
		return "", nil, err
	}
	severity, err := b.store.GetScopeSeverity(ctx, chatID, topicID)
	if err != nil {
		return "", nil, err
	}
	instantDisabled, err := b.store.GetScopeInstantDisabled(ctx, chatID, topicID)
	if err != nil {
		return "", nil, err
	}
	digestEnabled, digestLevel, err := b.store.GetScopeDigestSeverity(ctx, chatID, topicID)
	if err != nil {
		return "", nil, err
	}
	blocks, err := b.store.ListBlocks(ctx, chatID, topicID)
	if err != nil {
		return "", nil, err
	}
	blacklist, err := b.store.ListBlacklist(ctx, chatID, topicID)
	if err != nil {
		return "", nil, err
	}

	text := fmt.Sprintf("⚙️ <b>Настройки этого чата%s</b>\n\nКлючевых слов: %d\nИсточников включено: %d из %d\nПорог серьёзности: %s (дайджест: %s)\nБлоков: %d\nЧёрный список: %d",
		topicSuffix(topicID), len(keywords), len(enabled), len(b.registry.Names()), instantLabel(instantDisabled, severity), digestLabel(digestEnabled, digestLevel), len(blocks), len(blacklist))

	kb := tu.InlineKeyboard(
		tu.InlineKeyboardRow(tu.InlineKeyboardButton(fmt.Sprintf("🔑 Ключевые слова (%d)", len(keywords))).WithCallbackData(cbKeywords)),
		tu.InlineKeyboardRow(tu.InlineKeyboardButton(fmt.Sprintf("🗂 Источники (%d/%d)", len(enabled), len(b.registry.Names()))).WithCallbackData(cbSources)),
		tu.InlineKeyboardRow(tu.InlineKeyboardButton(fmt.Sprintf("⚠️ Порог: %s · 📋 %s", instantLabel(instantDisabled, severity), digestLabel(digestEnabled, digestLevel))).WithCallbackData(cbSeverity)),
		tu.InlineKeyboardRow(tu.InlineKeyboardButton(fmt.Sprintf("🎯 Блоки (%d)", len(blocks))).WithCallbackData(cbBlocks)),
		tu.InlineKeyboardRow(tu.InlineKeyboardButton(fmt.Sprintf("🚫 Чёрный список (%d)", len(blacklist))).WithCallbackData(cbBlacklist)),
		tu.InlineKeyboardRow(tu.InlineKeyboardButton("✖ Закрыть").WithCallbackData(cbClose)),
	)
	return text, kb, nil
}

func (b *Bot) keywordsMenuView(ctx context.Context, chatID int64, topicID int) (string, *telego.InlineKeyboardMarkup, error) {
	keywords, err := b.store.ListKeywords(ctx, chatID, topicID)
	if err != nil {
		return "", nil, err
	}

	text := "🔑 Ключевые слова (нажмите, чтобы удалить):"
	if len(keywords) == 0 {
		text = "🔑 Ключевых слов пока нет."
	}
	shown := keywords
	if len(shown) > maxKeywordButtons {
		shown = shown[:maxKeywordButtons]
		text += fmt.Sprintf("\n\n(показаны первые %d из %d)", maxKeywordButtons, len(keywords))
	}

	var rows [][]telego.InlineKeyboardButton
	for i, kw := range shown {
		rows = append(rows, tu.InlineKeyboardRow(
			tu.InlineKeyboardButton("❌ "+kw).WithCallbackData(cbKeywordDel+strconv.Itoa(i)),
		))
	}
	rows = append(rows,
		tu.InlineKeyboardRow(tu.InlineKeyboardButton("➕ Добавить").WithCallbackData(cbKeywordAdd)),
		tu.InlineKeyboardRow(tu.InlineKeyboardButton("⬅ Назад").WithCallbackData(cbMenu)),
	)

	return text, tu.InlineKeyboard(rows...), nil
}

func (b *Bot) sourcesMenuView(ctx context.Context, chatID int64, topicID int) (string, *telego.InlineKeyboardMarkup, error) {
	enabled, err := b.store.ListSources(ctx, chatID, topicID)
	if err != nil {
		return "", nil, err
	}
	enabledSet := make(map[string]struct{}, len(enabled))
	for _, s := range enabled {
		enabledSet[s] = struct{}{}
	}

	names := b.registry.Names()
	sort.Strings(names)

	var rows [][]telego.InlineKeyboardButton
	for _, n := range names {
		mark := "⬜"
		if _, ok := enabledSet[n]; ok {
			mark = "✅"
		}
		rows = append(rows, tu.InlineKeyboardRow(
			tu.InlineKeyboardButton(mark+" "+displaySourceName(n)).WithCallbackData(cbSourceTog+n),
		))
	}
	rows = append(rows, tu.InlineKeyboardRow(tu.InlineKeyboardButton("⬅ Назад").WithCallbackData(cbMenu)))

	return "🗂 Источники (нажмите, чтобы включить/выключить):", tu.InlineKeyboard(rows...), nil
}

func topicSuffix(topicID int) string {
	if topicID == 0 {
		return ""
	}
	return fmt.Sprintf(" (тема %d)", topicID)
}

// handleCallbackQuery dispatches every "s:..." inline-keyboard button press.
func (b *Bot) handleCallbackQuery(ctx *th.Context, query telego.CallbackQuery) error {
	maybeMsg := query.Message
	if maybeMsg == nil || !maybeMsg.IsAccessible() || maybeMsg.Message() == nil {
		b.answerCallback(ctx, query.ID, "Меню устарело, отправьте /settings ещё раз.", true)
		return nil
	}
	msg := maybeMsg.Message()
	chatID, topicID, messageID := msg.Chat.ID, topicIDOf(*msg), msg.MessageID

	// Any button press cancels a previously armed "waiting for keyword
	// input" prompt for this user/scope; cbKeywordAdd re-arms it right
	// after, so this is a no-op for that one case.
	b.clearPending(pendingKey{chatID: chatID, topicID: topicID, userID: query.From.ID})

	data := query.Data
	switch {
	case data == cbMenu:
		b.showMainMenu(ctx, query, chatID, topicID, messageID)

	case data == cbClose:
		b.closeMenu(ctx, query, chatID, messageID)

	case data == cbKeywords:
		b.showKeywordsMenu(ctx, query, chatID, topicID, messageID)

	case data == cbKeywordAdd:
		if !b.guardAdminCallback(ctx, query, chatID, msg.Chat.Type) {
			return nil
		}
		b.setPending(pendingKey{chatID: chatID, topicID: topicID, userID: query.From.ID}, pendingAddKeyword)
		cancelKb := tu.InlineKeyboard(tu.InlineKeyboardRow(tu.InlineKeyboardButton("❌ Отмена").WithCallbackData(cbKeywords)))
		b.editMenu(ctx, chatID, messageID,
			"✍️ Отправьте одно или несколько ключевых слов через пробел одним сообщением (например: nginx iptables nft). "+
				"Многословную фразу — в кавычках: \"remote code execution\".",
			cancelKb)
		b.answerCallback(ctx, query.ID, "", false)

	case strings.HasPrefix(data, cbKeywordDel):
		if !b.guardAdminCallback(ctx, query, chatID, msg.Chat.Type) {
			return nil
		}
		b.deleteKeywordByIndex(ctx, query, chatID, topicID, messageID, strings.TrimPrefix(data, cbKeywordDel))

	case data == cbSources:
		b.showSourcesMenu(ctx, query, chatID, topicID, messageID)

	case strings.HasPrefix(data, cbSourceTog):
		if !b.guardAdminCallback(ctx, query, chatID, msg.Chat.Type) {
			return nil
		}
		b.toggleSource(ctx, query, chatID, topicID, messageID, strings.TrimPrefix(data, cbSourceTog))

	case strings.HasPrefix(data, cbLookbackPage):
		b.showLookbackPage(ctx, query, chatID, topicID, messageID, strings.TrimPrefix(data, cbLookbackPage))

	case strings.HasPrefix(data, "tm:"):
		b.handleThreatModelCallback(ctx, query, chatID, topicID, messageID, msg.Chat.Type, data)

	case data == cbSeverity:
		b.showSeverityMenu(ctx, query, chatID, topicID, messageID)

	case strings.HasPrefix(data, cbSeveritySet):
		if !b.guardAdminCallback(ctx, query, chatID, msg.Chat.Type) {
			return nil
		}
		b.setSeverityLevel(ctx, query, chatID, topicID, messageID, strings.TrimPrefix(data, cbSeveritySet))

	case data == cbSeverityInstantOff:
		if !b.guardAdminCallback(ctx, query, chatID, msg.Chat.Type) {
			return nil
		}
		b.setSeverityInstantOff(ctx, query, chatID, topicID, messageID)

	case data == cbSeverityDigestOff:
		if !b.guardAdminCallback(ctx, query, chatID, msg.Chat.Type) {
			return nil
		}
		b.setSeverityDigestOff(ctx, query, chatID, topicID, messageID)

	case strings.HasPrefix(data, cbSeverityDigestSet):
		if !b.guardAdminCallback(ctx, query, chatID, msg.Chat.Type) {
			return nil
		}
		b.setSeverityDigestLevel(ctx, query, chatID, topicID, messageID, strings.TrimPrefix(data, cbSeverityDigestSet))

	case data == cbBlocks:
		b.showBlocksMenu(ctx, query, chatID, topicID, messageID)

	case data == cbBlockNew:
		if !b.guardAdminCallback(ctx, query, chatID, msg.Chat.Type) {
			return nil
		}
		b.startNewBlock(ctx, query, chatID, topicID, messageID)

	case strings.HasPrefix(data, cbBlockKwAdd):
		if !b.guardAdminCallback(ctx, query, chatID, msg.Chat.Type) {
			return nil
		}
		if idx, ok := parseIntSuffix(strings.TrimPrefix(data, cbBlockKwAdd)); ok {
			b.startBlockKeywordAdd(ctx, query, chatID, topicID, messageID, idx)
		} else {
			b.answerCallback(ctx, query.ID, "", false)
		}

	case strings.HasPrefix(data, cbBlockKwDel):
		if !b.guardAdminCallback(ctx, query, chatID, msg.Chat.Type) {
			return nil
		}
		if blockIdx, kwIdx, ok := parseIntPair(strings.TrimPrefix(data, cbBlockKwDel)); ok {
			b.deleteBlockKeywordByIndex(ctx, query, chatID, topicID, messageID, blockIdx, kwIdx)
		} else {
			b.answerCallback(ctx, query.ID, "", false)
		}

	case strings.HasPrefix(data, cbBlockSevSet):
		if !b.guardAdminCallback(ctx, query, chatID, msg.Chat.Type) {
			return nil
		}
		if blockIdx, level, ok := parseIntPair(strings.TrimPrefix(data, cbBlockSevSet)); ok {
			b.setBlockSeverityByIndex(ctx, query, chatID, topicID, messageID, blockIdx, level)
		} else {
			b.answerCallback(ctx, query.ID, "", false)
		}

	case strings.HasPrefix(data, cbBlockInstantOff):
		if !b.guardAdminCallback(ctx, query, chatID, msg.Chat.Type) {
			return nil
		}
		if idx, ok := parseIntSuffix(strings.TrimPrefix(data, cbBlockInstantOff)); ok {
			b.setBlockInstantOffByIndex(ctx, query, chatID, topicID, messageID, idx)
		} else {
			b.answerCallback(ctx, query.ID, "", false)
		}

	case strings.HasPrefix(data, cbBlockDigestOff):
		if !b.guardAdminCallback(ctx, query, chatID, msg.Chat.Type) {
			return nil
		}
		if idx, ok := parseIntSuffix(strings.TrimPrefix(data, cbBlockDigestOff)); ok {
			b.setBlockDigestOffByIndex(ctx, query, chatID, topicID, messageID, idx)
		} else {
			b.answerCallback(ctx, query.ID, "", false)
		}

	case strings.HasPrefix(data, cbBlockDigestSet):
		if !b.guardAdminCallback(ctx, query, chatID, msg.Chat.Type) {
			return nil
		}
		if blockIdx, level, ok := parseIntPair(strings.TrimPrefix(data, cbBlockDigestSet)); ok {
			b.setBlockDigestSeverityByIndex(ctx, query, chatID, topicID, messageID, blockIdx, level)
		} else {
			b.answerCallback(ctx, query.ID, "", false)
		}

	case strings.HasPrefix(data, cbBlockDel):
		if !b.guardAdminCallback(ctx, query, chatID, msg.Chat.Type) {
			return nil
		}
		if idx, ok := parseIntSuffix(strings.TrimPrefix(data, cbBlockDel)); ok {
			b.deleteBlockByIndex(ctx, query, chatID, topicID, messageID, idx)
		} else {
			b.answerCallback(ctx, query.ID, "", false)
		}

	case strings.HasPrefix(data, cbBlockView):
		if idx, ok := parseIntSuffix(strings.TrimPrefix(data, cbBlockView)); ok {
			b.showBlockDetail(ctx, query, chatID, topicID, messageID, idx)
		} else {
			b.answerCallback(ctx, query.ID, "", false)
		}

	// cbBlockBlAdd and cbBlockBlDel are checked before cbBlockBl, since
	// cbBlockBl ("s:blk:bl:") is a literal string prefix of both — the more
	// specific callback_data must win, or a tap on "Add"/a delete button
	// would be swallowed by the shorter "view this block's blacklist" case.
	case strings.HasPrefix(data, cbBlockBlAdd):
		if !b.guardAdminCallback(ctx, query, chatID, msg.Chat.Type) {
			return nil
		}
		if idx, ok := parseIntSuffix(strings.TrimPrefix(data, cbBlockBlAdd)); ok {
			b.startBlockBlacklistAdd(ctx, query, chatID, topicID, messageID, idx)
		} else {
			b.answerCallback(ctx, query.ID, "", false)
		}

	case strings.HasPrefix(data, cbBlockBlDel):
		if !b.guardAdminCallback(ctx, query, chatID, msg.Chat.Type) {
			return nil
		}
		if blockIdx, termIdx, ok := parseIntPair(strings.TrimPrefix(data, cbBlockBlDel)); ok {
			b.deleteBlockBlacklistByIndex(ctx, query, chatID, topicID, messageID, blockIdx, termIdx)
		} else {
			b.answerCallback(ctx, query.ID, "", false)
		}

	case strings.HasPrefix(data, cbBlockBl):
		if idx, ok := parseIntSuffix(strings.TrimPrefix(data, cbBlockBl)); ok {
			b.showBlockBlacklistMenu(ctx, query, chatID, topicID, messageID, idx)
		} else {
			b.answerCallback(ctx, query.ID, "", false)
		}

	case data == cbBlacklist:
		b.showBlacklistMenu(ctx, query, chatID, topicID, messageID)

	case data == cbBlacklistAdd:
		if !b.guardAdminCallback(ctx, query, chatID, msg.Chat.Type) {
			return nil
		}
		b.startBlacklistAdd(ctx, query, chatID, topicID, messageID)

	case strings.HasPrefix(data, cbBlacklistDel):
		if !b.guardAdminCallback(ctx, query, chatID, msg.Chat.Type) {
			return nil
		}
		b.deleteBlacklistByIndex(ctx, query, chatID, topicID, messageID, strings.TrimPrefix(data, cbBlacklistDel))

	default:
		b.answerCallback(ctx, query.ID, "", false)
	}

	return nil
}

func (b *Bot) showMainMenu(ctx context.Context, query telego.CallbackQuery, chatID int64, topicID, messageID int) {
	text, kb, err := b.mainMenuView(ctx, chatID, topicID)
	if err != nil {
		b.logger.Error("building main menu", "chat_id", chatID, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось загрузить меню.", true)
		return
	}
	b.editMenu(ctx, chatID, messageID, text, kb)
	b.answerCallback(ctx, query.ID, "", false)
}

func (b *Bot) showKeywordsMenu(ctx context.Context, query telego.CallbackQuery, chatID int64, topicID, messageID int) {
	text, kb, err := b.keywordsMenuView(ctx, chatID, topicID)
	if err != nil {
		b.logger.Error("building keywords menu", "chat_id", chatID, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось загрузить меню.", true)
		return
	}
	b.editMenu(ctx, chatID, messageID, text, kb)
	b.answerCallback(ctx, query.ID, "", false)
}

func (b *Bot) showSourcesMenu(ctx context.Context, query telego.CallbackQuery, chatID int64, topicID, messageID int) {
	text, kb, err := b.sourcesMenuView(ctx, chatID, topicID)
	if err != nil {
		b.logger.Error("building sources menu", "chat_id", chatID, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось загрузить меню.", true)
		return
	}
	b.editMenu(ctx, chatID, messageID, text, kb)
	b.answerCallback(ctx, query.ID, "", false)
}

func (b *Bot) closeMenu(ctx context.Context, query telego.CallbackQuery, chatID int64, messageID int) {
	b.editMenu(ctx, chatID, messageID, "Настройки закрыты. /settings — открыть снова.",
		&telego.InlineKeyboardMarkup{InlineKeyboard: [][]telego.InlineKeyboardButton{}})
	b.answerCallback(ctx, query.ID, "", false)
}

func (b *Bot) deleteKeywordByIndex(ctx context.Context, query telego.CallbackQuery, chatID int64, topicID, messageID int, idxStr string) {
	idx, err := strconv.Atoi(idxStr)
	if err != nil {
		b.answerCallback(ctx, query.ID, "", false)
		return
	}

	keywords, err := b.store.ListKeywords(ctx, chatID, topicID)
	if err != nil {
		b.logger.Error("listing keywords", "chat_id", chatID, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось удалить.", true)
		return
	}
	if idx < 0 || idx >= len(keywords) {
		// The list changed since this menu was rendered; just refresh it.
		b.showKeywordsMenu(ctx, query, chatID, topicID, messageID)
		return
	}

	removed := keywords[idx]
	if _, err := b.store.RemoveKeyword(ctx, chatID, topicID, removed); err != nil {
		b.logger.Error("removing keyword", "chat_id", chatID, "keyword", removed, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось удалить.", true)
		return
	}

	text, kb, err := b.keywordsMenuView(ctx, chatID, topicID)
	if err != nil {
		b.logger.Error("building keywords menu", "chat_id", chatID, "error", err)
		b.answerCallback(ctx, query.ID, "Удалено: "+removed, false)
		return
	}
	b.editMenu(ctx, chatID, messageID, text, kb)
	b.answerCallback(ctx, query.ID, "Удалено: "+removed, false)
}

func (b *Bot) toggleSource(ctx context.Context, query telego.CallbackQuery, chatID int64, topicID, messageID int, name string) {
	if _, ok := b.registry.Get(name); !ok {
		b.answerCallback(ctx, query.ID, "", false)
		return
	}

	enabled, err := b.store.ListSources(ctx, chatID, topicID)
	if err != nil {
		b.logger.Error("listing sources", "chat_id", chatID, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось изменить.", true)
		return
	}

	toast := "Включено: " + name
	isEnabled := slices.Contains(enabled, name)

	if isEnabled {
		_, err = b.store.RemoveSource(ctx, chatID, topicID, name)
		toast = "Отключено: " + name
	} else {
		err = b.store.AddSource(ctx, chatID, topicID, name)
	}
	if err != nil {
		b.logger.Error("toggling source", "chat_id", chatID, "source", name, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось изменить.", true)
		return
	}

	text, kb, err := b.sourcesMenuView(ctx, chatID, topicID)
	if err != nil {
		b.logger.Error("building sources menu", "chat_id", chatID, "error", err)
		b.answerCallback(ctx, query.ID, toast, false)
		return
	}
	b.editMenu(ctx, chatID, messageID, text, kb)
	b.answerCallback(ctx, query.ID, toast, false)
}

// editMenu rewrites a previously sent menu message's text and keyboard in
// place. kb may be nil to leave the existing keyboard untouched, or an
// empty (non-nil) markup to clear it.
func (b *Bot) editMenu(ctx context.Context, chatID int64, messageID int, text string, kb *telego.InlineKeyboardMarkup) {
	params := (&telego.EditMessageTextParams{}).
		WithChatID(tu.ID(chatID)).
		WithMessageID(messageID).
		WithText(text).
		WithParseMode(telego.ModeHTML).
		// editMessageText does not inherit the original message's
		// link_preview_options — omitting this here re-enables a preview
		// for the first URL in text even though the original SendMessage
		// disabled one (observed via /lookback pagination: paging back to
		// a page whose text starts with a vulnerability link re-triggered
		// a preview card that the initial send had correctly suppressed).
		WithLinkPreviewOptions(&telego.LinkPreviewOptions{IsDisabled: true})
	if kb != nil {
		params = params.WithReplyMarkup(kb)
	}
	if _, err := b.tg.EditMessageText(ctx, params); err != nil {
		b.logger.Error("editing settings menu", "chat_id", chatID, "message_id", messageID, "error", err)
	}
}

// answerCallback dismisses the client-side loading spinner on a callback
// query, optionally showing a short toast (or a blocking alert).
func (b *Bot) answerCallback(ctx context.Context, queryID, text string, alert bool) {
	params := tu.CallbackQuery(queryID)
	if text != "" {
		params = params.WithText(text)
	}
	if alert {
		params = params.WithShowAlert()
	}
	if err := b.tg.AnswerCallbackQuery(ctx, params); err != nil {
		b.logger.Error("answering callback query", "error", err)
	}
}

// guardAdminCallback is the callback-query counterpart of guardAdmin: it
// answers the query with a blocking alert and reports false if the sender
// is not allowed to run configuration-mutating actions in chatID.
func (b *Bot) guardAdminCallback(ctx context.Context, query telego.CallbackQuery, chatID int64, chatType string) bool {
	allowed, err := b.requireAdmin(ctx, chatID, chatType, query.From.ID)
	if err != nil {
		b.logger.Error("checking admin rights", "chat_id", chatID, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось проверить права администратора.", true)
		return false
	}
	if !allowed {
		b.answerCallback(ctx, query.ID, "⛔ Только для администраторов чата.", true)
		return false
	}
	return true
}

// handlePendingMessage captures a message (text or, for pendingImportSettings,
// a document) as input for a pending action started via the settings menu,
// /threatmodel, or /import. Messages from users/scopes with no pending
// action are ignored silently. Not text-only (despite most pending kinds
// expecting text) because /import needs to capture an uploaded document
// through the exact same "prompt, then consume the next message" flow —
// see registerHandlers' predicate for this handler.
func (b *Bot) handlePendingMessage(ctx *th.Context, m telego.Message) error {
	userID := userIDOf(m)
	if userID == 0 {
		return nil
	}

	key := pendingKey{chatID: m.Chat.ID, topicID: topicIDOf(m), userID: userID}
	state, ok := b.takePending(key)
	if !ok {
		return nil
	}

	switch state.kind {
	case pendingAddKeyword:
		b.handlePendingAddKeyword(ctx, m, key)
	case pendingThreatModelDescription:
		b.handlePendingThreatModelDescription(ctx, m, key)
	case pendingNewBlockName:
		b.handlePendingNewBlockName(ctx, m, key)
	case pendingBlockKeyword:
		b.handlePendingBlockKeyword(ctx, m, key, state.blockIndex)
	case pendingBlacklistAdd:
		b.handlePendingBlacklistAdd(ctx, m, key)
	case pendingBlockBlacklistAdd:
		b.handlePendingBlockBlacklistAdd(ctx, m, key, state.blockIndex)
	case pendingImportSettings:
		b.handlePendingImportSettings(ctx, m, key)
	}
	return nil
}

func (b *Bot) handlePendingAddKeyword(ctx *th.Context, m telego.Message, key pendingKey) {
	words := textutil.NormalizeWords(textutil.SplitPhrases(m.Text))
	if len(words) == 0 {
		b.reply(ctx, m, "Не нашёл ни одного слова. Откройте /settings и попробуйте снова.")
		return
	}
	added := b.addKeywords(ctx, key.chatID, key.topicID, words)
	if len(added) == 0 {
		b.reply(ctx, m, "⚠️ Не удалось добавить ключевые слова.")
		return
	}

	text, kb, err := b.keywordsMenuView(ctx, key.chatID, key.topicID)
	if err != nil {
		b.logger.Error("building keywords menu", "chat_id", key.chatID, "error", err)
		b.reply(ctx, m, "✅ Добавлены ключевые слова:\n"+bulletList(added))
		return
	}
	reply := tu.Message(tu.ID(key.chatID), "✅ Добавлены ключевые слова:\n"+bulletList(added)+"\n\n"+text).
		WithParseMode(telego.ModeHTML).WithReplyMarkup(kb)
	if key.topicID != 0 {
		reply = reply.WithMessageThreadID(key.topicID)
	}
	if _, err := ctx.Bot().SendMessage(ctx, reply); err != nil {
		b.logger.Error("sending keywords menu", "chat_id", key.chatID, "error", err)
	}
}
