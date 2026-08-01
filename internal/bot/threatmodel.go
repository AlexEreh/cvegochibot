// /threatmodel: given a free-text description of an infrastructure or
// product and its area of responsibility, generates an intruder model
// ("модель нарушителя"), a threat model ("модель угроз"), and a list of
// technology/product keywords via an LLM — then, on confirmation, feeds
// those keywords into the same keyword system /settings uses, connecting
// the analysis to the bot's actual vulnerability search.
package bot

import (
	"context"
	"fmt"
	"html"
	"strings"
	"time"

	"github.com/mymmrac/telego"
	th "github.com/mymmrac/telego/telegohandler"
	tu "github.com/mymmrac/telego/telegoutil"

	"github.com/alexereshkin/cvegochibot/internal/threatmodel"
)

const (
	cbThreatModelStart  = "tm:start"
	cbThreatModelRegen  = "tm:regen"
	cbThreatModelDelete = "tm:del"
	cbThreatModelAddKw  = "tm:addkw"
	cbThreatModelClose  = "tm:close"
)

const threatModelNotConfiguredText = "🤖 Генерация модели нарушителя/угроз не настроена.\n\n" +
	"Нужен OpenAI-совместимый LLM-провайдер: задайте <code>threatmodel.llm.base_url</code>, " +
	"<code>threatmodel.llm.api_key</code>, <code>threatmodel.llm.model</code> в конфиге (или " +
	"BOT_LLM_BASE_URL / BOT_LLM_API_KEY / BOT_LLM_MODEL в окружении). Подробности — в README, раздел «/threatmodel»."

const threatModelPromptText = "✍️ Опишите одним сообщением инфраструктуру или продукт и зону ответственности " +
	"(например: «веб-сервис на nginx + PostgreSQL, отвечаю за бэкенд и БД»). " +
	"По описанию будут сгенерированы модель нарушителя, модель угроз и предложены ключевые слова для поиска уязвимостей."

const threatModelGeneratingText = "⏳ Генерирую модель нарушителя, модель угроз и ключевые слова — это может занять до минуты…"

// generationCacheTTL bounds how long a generated result's keywords stay
// available to accept via the "add as keywords" button, mirroring
// pendingTTL: long enough for a human to read the result and decide, short
// enough that a scope that generates and then never confirms doesn't leak
// memory indefinitely.
const generationCacheTTL = 15 * time.Minute

// scopeKey identifies a chat/topic, deliberately without a user component:
// the keyword suggestions a generation produces are chat/topic-scoped
// configuration (like the keywords themselves), so any admin in that scope
// — not just whoever triggered the generation — can confirm them.
type scopeKey struct {
	chatID  int64
	topicID int
}

// threatModelAction is what /threatmodel should do for a given
// (saved-profile, LLM-configured) combination — see decideThreatModelAction.
// Split out from handleThreatModel as a pure function so the routing
// decision (in particular: a saved profile always wins over an unconfigured
// LLM, fixing the bug where an unconfigured LLM used to make /threatmodel
// unusable even for a chat with a profile saved from a previous run) is
// unit-testable without mocking telego.Bot.SendMessage.
type threatModelAction int

const (
	// actionShowProfile: a profile exists — show it (see threatModelMenuView),
	// regardless of whether the LLM is configured right now.
	actionShowProfile threatModelAction = iota
	// actionPromptNew: no profile exists, but the LLM is configured — prompt
	// for a description to create one.
	actionPromptNew
	// actionNotConfigured: no profile exists and the LLM isn't configured —
	// nothing to show and nothing that can be created.
	actionNotConfigured
)

// decideThreatModelAction is the routing decision at the core of
// handleThreatModel: hasProfile takes priority over configured, so a saved
// profile from a previous run stays reachable even if the LLM config was
// since removed — only creating a brand-new profile actually requires it.
func decideThreatModelAction(hasProfile, configured bool) threatModelAction {
	switch {
	case hasProfile:
		return actionShowProfile
	case configured:
		return actionPromptNew
	default:
		return actionNotConfigured
	}
}

func (b *Bot) handleThreatModel(ctx *th.Context, m telego.Message) error {
	if !b.guardAdmin(ctx, m) {
		return nil
	}

	chatID, topicID := m.Chat.ID, topicIDOf(m)
	description, ok, err := b.store.GetThreatProfile(ctx, chatID, topicID)
	if err != nil {
		b.logger.Error("reading threat profile", "chat_id", chatID, "error", err)
		b.reply(ctx, m, "⚠️ Не удалось получить сохранённый профиль.")
		return nil
	}

	switch decideThreatModelAction(ok, b.threatModel.Configured()) {
	case actionNotConfigured:
		b.reply(ctx, m, threatModelNotConfiguredText)

	case actionPromptNew:
		userID := userIDOf(m)
		if userID == 0 {
			b.reply(ctx, m, "⚠️ Не удалось определить пользователя.")
			return nil
		}
		b.setPending(pendingKey{chatID: chatID, topicID: topicID, userID: userID}, pendingThreatModelDescription)
		b.sendWithCancel(ctx, m, threatModelPromptText, cbThreatModelClose)

	case actionShowProfile:
		// threatModelMenuView omits the regenerate/edit actions when the
		// LLM isn't configured right now, since both would need to call it
		// — viewing and deleting the saved profile stay available either way.
		text, kb := threatModelMenuView(description, b.threatModel.Configured())
		b.sendMenu(ctx, m, text, kb)
	}
	return nil
}

// threatModelMenuView renders the menu shown for a chat/topic that already
// has a saved profile. When configured is false, the actions that would
// need an LLM call (regenerate, edit-then-regenerate) are omitted — only
// viewing (the text above the buttons) and deleting the saved profile stay
// available.
func threatModelMenuView(description string, configured bool) (string, *telego.InlineKeyboardMarkup) {
	text := fmt.Sprintf("🤖 Профиль для анализа угроз:\n<i>%s</i>", html.EscapeString(truncate(description, 300)))

	var rows [][]telego.InlineKeyboardButton
	if configured {
		rows = append(rows,
			tu.InlineKeyboardRow(tu.InlineKeyboardButton("🔁 Перегенерировать").WithCallbackData(cbThreatModelRegen)),
			tu.InlineKeyboardRow(tu.InlineKeyboardButton("✏️ Изменить описание").WithCallbackData(cbThreatModelStart)),
		)
	} else {
		text += "\n\n⚠️ Генерация не настроена — доступны только просмотр и удаление сохранённого профиля. Подробности — в README, раздел «/threatmodel»."
	}
	rows = append(rows,
		tu.InlineKeyboardRow(tu.InlineKeyboardButton("🗑 Удалить профиль").WithCallbackData(cbThreatModelDelete)),
		tu.InlineKeyboardRow(tu.InlineKeyboardButton("❌ Закрыть").WithCallbackData(cbThreatModelClose)),
	)
	return text, tu.InlineKeyboard(rows...)
}

// handleThreatModelCallback dispatches every "tm:..." inline-keyboard
// button press. Called from handleCallbackQuery.
func (b *Bot) handleThreatModelCallback(ctx context.Context, query telego.CallbackQuery, chatID int64, topicID, messageID int, chatType, data string) {
	switch data {
	case cbThreatModelStart:
		if !b.guardAdminCallback(ctx, query, chatID, chatType) {
			return
		}
		// Defense in depth: threatModelMenuView omits this button when
		// unconfigured, but a menu message rendered before the LLM config
		// was removed (and the bot restarted) could still show a stale one.
		if !b.threatModel.Configured() {
			b.answerCallback(ctx, query.ID, "⚠️ Генерация не настроена.", true)
			return
		}
		b.setPending(pendingKey{chatID: chatID, topicID: topicID, userID: query.From.ID}, pendingThreatModelDescription)
		cancelKb := tu.InlineKeyboard(tu.InlineKeyboardRow(tu.InlineKeyboardButton("❌ Отмена").WithCallbackData(cbThreatModelClose)))
		b.editMenu(ctx, chatID, messageID, threatModelPromptText, cancelKb)
		b.answerCallback(ctx, query.ID, "", false)

	case cbThreatModelRegen:
		if !b.guardAdminCallback(ctx, query, chatID, chatType) {
			return
		}
		if !b.threatModel.Configured() {
			b.answerCallback(ctx, query.ID, "⚠️ Генерация не настроена.", true)
			return
		}
		b.regenerateThreatModel(ctx, query, chatID, topicID, messageID)

	case cbThreatModelDelete:
		if !b.guardAdminCallback(ctx, query, chatID, chatType) {
			return
		}
		if _, err := b.store.DeleteThreatProfile(ctx, chatID, topicID); err != nil {
			b.logger.Error("deleting threat profile", "chat_id", chatID, "error", err)
			b.answerCallback(ctx, query.ID, "⚠️ Не удалось удалить профиль.", true)
			return
		}
		b.editMenu(ctx, chatID, messageID, "🗑 Профиль удалён. /threatmodel — начать заново.",
			&telego.InlineKeyboardMarkup{InlineKeyboard: [][]telego.InlineKeyboardButton{}})
		b.answerCallback(ctx, query.ID, "", false)

	case cbThreatModelAddKw:
		if !b.guardAdminCallback(ctx, query, chatID, chatType) {
			return
		}
		b.confirmThreatModelKeywords(ctx, query, chatID, topicID, messageID)

	case cbThreatModelClose:
		b.clearPending(pendingKey{chatID: chatID, topicID: topicID, userID: query.From.ID})
		b.editMenu(ctx, chatID, messageID, "Закрыто. /threatmodel — открыть снова.",
			&telego.InlineKeyboardMarkup{InlineKeyboard: [][]telego.InlineKeyboardButton{}})
		b.answerCallback(ctx, query.ID, "", false)

	default:
		b.answerCallback(ctx, query.ID, "", false)
	}
}

func (b *Bot) regenerateThreatModel(ctx context.Context, query telego.CallbackQuery, chatID int64, topicID, messageID int) {
	description, ok, err := b.store.GetThreatProfile(ctx, chatID, topicID)
	if err != nil || !ok {
		if err != nil {
			b.logger.Error("reading threat profile", "chat_id", chatID, "error", err)
		}
		b.answerCallback(ctx, query.ID, "⚠️ Профиль не найден, опишите заново через /threatmodel.", true)
		return
	}

	b.answerCallback(ctx, query.ID, "", false)
	b.editMenu(ctx, chatID, messageID, threatModelGeneratingText, &telego.InlineKeyboardMarkup{InlineKeyboard: [][]telego.InlineKeyboardButton{}})

	result, err := b.threatModel.Generate(ctx, description)
	if err != nil {
		b.logger.Error("generating threat model", "chat_id", chatID, "error", err)
		b.editMenu(ctx, chatID, messageID, "⚠️ Не удалось сгенерировать анализ. Попробуйте позже: /threatmodel.", nil)
		return
	}

	b.cacheThreatModelKeywords(chatID, topicID, result.Keywords)
	text, kb := renderThreatModelResult(result)
	b.editMenu(ctx, chatID, messageID, text, kb)
}

func (b *Bot) confirmThreatModelKeywords(ctx context.Context, query telego.CallbackQuery, chatID int64, topicID, messageID int) {
	keywords, ok := b.takeThreatModelKeywords(chatID, topicID)
	if !ok {
		b.answerCallback(ctx, query.ID, "⚠️ Предложение устарело, перегенерируйте через /threatmodel.", true)
		return
	}

	added := b.addKeywords(ctx, chatID, topicID, keywords)
	if len(added) == 0 {
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось добавить ключевые слова.", true)
		return
	}

	b.editMenu(ctx, chatID, messageID, "✅ Добавлены ключевые слова:\n"+bulletList(added),
		&telego.InlineKeyboardMarkup{InlineKeyboard: [][]telego.InlineKeyboardButton{}})
	b.answerCallback(ctx, query.ID, "", false)
}

// handlePendingThreatModelDescription consumes the free-text description a
// user sent in response to threatModelPromptText: saves it as the scope's
// profile, then generates and shows the analysis.
func (b *Bot) handlePendingThreatModelDescription(ctx *th.Context, m telego.Message, key pendingKey) {
	description := strings.TrimSpace(m.Text)
	if description == "" {
		b.reply(ctx, m, "Не нашёл описания. Откройте /threatmodel и попробуйте снова.")
		return
	}
	// Defense in depth: reaching this pending state at all already implies
	// the LLM was configured when the prompt was shown (see
	// handleThreatModel/cbThreatModelStart), but checking again here avoids
	// the misleading "попробуйте позже" wording Generate's error would
	// otherwise produce for what is actually a permanent, not transient,
	// condition.
	if !b.threatModel.Configured() {
		b.reply(ctx, m, threatModelNotConfiguredText)
		return
	}

	if err := b.store.SetThreatProfile(ctx, key.chatID, key.topicID, description); err != nil {
		b.logger.Error("saving threat profile", "chat_id", key.chatID, "error", err)
		b.reply(ctx, m, "⚠️ Не удалось сохранить описание.")
		return
	}

	generating := tu.Message(tu.ID(key.chatID), threatModelGeneratingText)
	if key.topicID != 0 {
		generating = generating.WithMessageThreadID(key.topicID)
	}
	sent, err := ctx.Bot().SendMessage(ctx, generating)
	if err != nil {
		b.logger.Error("sending generating placeholder", "chat_id", key.chatID, "error", err)
		return
	}

	result, err := b.threatModel.Generate(ctx, description)
	if err != nil {
		b.logger.Error("generating threat model", "chat_id", key.chatID, "error", err)
		b.editMenu(ctx, key.chatID, sent.MessageID, "⚠️ Не удалось сгенерировать анализ. Попробуйте позже: /threatmodel.", nil)
		return
	}

	b.cacheThreatModelKeywords(key.chatID, key.topicID, result.Keywords)
	text, kb := renderThreatModelResult(result)
	b.editMenu(ctx, key.chatID, sent.MessageID, text, kb)
}

// renderThreatModelResult renders one generation as (text, keyboard). The
// keyboard offers to add the suggested keywords when there are any.
func renderThreatModelResult(r *threatmodel.Result) (string, *telego.InlineKeyboardMarkup) {
	var sb strings.Builder
	fmt.Fprintf(&sb, "🎭 <b>Модель нарушителя</b>\n%s\n\n", html.EscapeString(r.IntruderModel))
	fmt.Fprintf(&sb, "⚠️ <b>Модель угроз</b>\n%s", html.EscapeString(r.ThreatModel))

	var rows [][]telego.InlineKeyboardButton
	if len(r.Keywords) > 0 {
		fmt.Fprintf(&sb, "\n\n🔑 <b>Предлагаемые ключевые слова</b>\n%s", escapeJoin(r.Keywords))
		rows = append(rows, tu.InlineKeyboardRow(tu.InlineKeyboardButton("✅ Добавить как ключевые слова").WithCallbackData(cbThreatModelAddKw)))
	}
	rows = append(rows, tu.InlineKeyboardRow(tu.InlineKeyboardButton("❌ Закрыть").WithCallbackData(cbThreatModelClose)))

	return sb.String(), tu.InlineKeyboard(rows...)
}

// sendWithCancel sends text with a single "❌ Отмена" button wired to
// cancelCallback, into the same chat/topic as m.
func (b *Bot) sendWithCancel(ctx *th.Context, m telego.Message, text, cancelCallback string) {
	kb := tu.InlineKeyboard(tu.InlineKeyboardRow(tu.InlineKeyboardButton("❌ Отмена").WithCallbackData(cancelCallback)))
	b.sendMenu(ctx, m, text, kb)
}

// sendMenu sends text with an inline keyboard into the same chat/topic as
// m — the SendMessage counterpart to editMenu, for flows that start fresh
// (a command) rather than editing an existing menu message.
func (b *Bot) sendMenu(ctx *th.Context, m telego.Message, text string, kb *telego.InlineKeyboardMarkup) {
	msg := tu.Message(tu.ID(m.Chat.ID), text).WithParseMode(telego.ModeHTML).WithReplyMarkup(kb).
		WithLinkPreviewOptions(&telego.LinkPreviewOptions{IsDisabled: true})
	if topicID := topicIDOf(m); topicID != 0 {
		msg = msg.WithMessageThreadID(topicID)
	}
	if _, err := ctx.Bot().SendMessage(ctx, msg); err != nil {
		b.logger.Error("sending menu", "chat_id", m.Chat.ID, "error", err)
	}
}

// tmKeywordsEntry is one scope's cached generation keywords, so the
// "add as keywords" button doesn't need to round-trip the whole list
// through Telegram's ~64-byte callback_data (see Bot.tmKeywords).
type tmKeywordsEntry struct {
	keywords  []string
	expiresAt time.Time
}

func (b *Bot) cacheThreatModelKeywords(chatID int64, topicID int, keywords []string) {
	b.tmKeywordsMu.Lock()
	defer b.tmKeywordsMu.Unlock()
	b.tmKeywords[scopeKey{chatID: chatID, topicID: topicID}] = tmKeywordsEntry{keywords: keywords, expiresAt: time.Now().Add(generationCacheTTL)}
}

func (b *Bot) takeThreatModelKeywords(chatID int64, topicID int) ([]string, bool) {
	b.tmKeywordsMu.Lock()
	defer b.tmKeywordsMu.Unlock()
	key := scopeKey{chatID: chatID, topicID: topicID}
	entry, ok := b.tmKeywords[key]
	if !ok {
		return nil, false
	}
	delete(b.tmKeywords, key)
	if time.Now().After(entry.expiresAt) || len(entry.keywords) == 0 {
		return nil, false
	}
	return entry.keywords, true
}
