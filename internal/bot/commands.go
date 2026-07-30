package bot

import (
	"context"
	"fmt"
	"html"
	"sort"
	"strings"

	"github.com/mymmrac/telego"
	th "github.com/mymmrac/telego/telegohandler"
	tu "github.com/mymmrac/telego/telegoutil"
)

type commandDescription struct {
	name        string
	description string
}

// commandDescriptions lists every user-facing command, in the order shown
// by /help and registered with Telegram's command menu.
var commandDescriptions = []commandDescription{
	{"start", "Начало работы с ботом"},
	{"help", "Список команд"},
	{"keywords", "Показать ключевые слова этого чата/топика"},
	{"addkeyword", "Добавить ключевые слова, напр. /addkeyword nginx iptables nft"},
	{"delkeyword", "Удалить ключевые слова"},
	{"sources", "Показать доступные и включённые базы уязвимостей"},
	{"addsource", "Включить базу уязвимостей, напр. /addsource nvd"},
	{"delsource", "Отключить базу уязвимостей"},
	{"status", "Текущая конфигурация этого чата/топика"},
	{"settings", "Настройки кнопками"},
	{"lookback", "Найти все известные уязвимости по текущим ключевым словам"},
}

func (b *Bot) registerHandlers() {
	g := b.handler.BaseGroup()

	g.HandleMessage(b.handleStart, b.commandFor("start"))
	g.HandleMessage(b.handleHelp, b.commandFor("help"))
	g.HandleMessage(b.handleListKeywords, b.commandFor("keywords"))
	g.HandleMessage(b.handleAddKeyword, b.commandFor("addkeyword"))
	g.HandleMessage(b.handleDelKeyword, b.commandFor("delkeyword"))
	g.HandleMessage(b.handleListSources, b.commandFor("sources"))
	g.HandleMessage(b.handleAddSource, b.commandFor("addsource"))
	g.HandleMessage(b.handleDelSource, b.commandFor("delsource"))
	g.HandleMessage(b.handleStatus, b.commandFor("status"))
	g.HandleMessage(b.handleSettings, b.commandFor("settings"))
	g.HandleMessage(b.handleLookback, b.commandFor("lookback"))
	g.HandleMessage(b.handleUnknownCommand, th.AnyCommandToMe(b.username))
	g.HandleMessage(b.handlePendingText, th.And(th.AnyMessageWithText(), th.Not(th.AnyCommand())))

	g.HandleCallbackQuery(b.handleCallbackQuery, th.AnyCallbackQueryWithMessage())
}

// commandFor matches messages invoking command, addressed either with no
// @username suffix or explicitly to this bot's own username — but not to a
// different bot, which Telegram would otherwise deliver here too (see the
// Bot.username field doc).
func (b *Bot) commandFor(command string) th.Predicate {
	return func(_ context.Context, update telego.Update) bool {
		if update.Message == nil {
			return false
		}
		cmd, username, _ := tu.ParseCommandPayload(update.Message.Text)
		if !strings.EqualFold(cmd, command) {
			return false
		}
		return username == "" || strings.EqualFold(username, b.username)
	}
}

// reply sends text back into the same chat and, if the triggering message
// belongs to a forum topic, the same topic.
func (b *Bot) reply(ctx context.Context, m telego.Message, text string) {
	msg := tu.Message(tu.ID(m.Chat.ID), text).WithParseMode(telego.ModeHTML)
	if topicID := topicIDOf(m); topicID != 0 {
		msg = msg.WithMessageThreadID(topicID)
	}
	if _, err := b.tg.SendMessage(ctx, msg); err != nil {
		b.logger.Error("sending reply", "chat_id", m.Chat.ID, "error", err)
	}
}

// topicIDOf returns the forum topic a message belongs to, or 0 if the chat
// has no topics or the message is in the topic-less "General" area.
func topicIDOf(m telego.Message) int {
	if m.IsTopicMessage {
		return m.MessageThreadID
	}
	return 0
}

// userIDOf returns the sending user's ID, or 0 if the message has no
// identifiable sender (e.g. a channel post).
func userIDOf(m telego.Message) int64 {
	if m.From == nil {
		return 0
	}
	return m.From.ID
}

// requireAdmin reports whether userID is allowed to run configuration-
// mutating actions in the given chat: always true in private chats and when
// admin restriction is disabled, otherwise true only for chat
// administrators/owners. userID of 0 (unknown sender) is never allowed in a
// restricted chat.
func (b *Bot) requireAdmin(ctx context.Context, chatID int64, chatType string, userID int64) (bool, error) {
	if !b.requireGroupAdmin || chatType == telego.ChatTypePrivate {
		return true, nil
	}
	if userID == 0 {
		return false, nil
	}

	member, err := b.tg.GetChatMember(ctx, (&telego.GetChatMemberParams{}).
		WithChatID(tu.ID(chatID)).
		WithUserID(userID))
	if err != nil {
		return false, fmt.Errorf("bot: checking chat admin status: %w", err)
	}

	switch member.MemberStatus() {
	case telego.MemberStatusCreator, telego.MemberStatusAdministrator:
		return true, nil
	default:
		return false, nil
	}
}

// guardAdmin runs requireAdmin for the sender of m and, if the check fails
// or the sender isn't allowed, replies with an explanation and reports
// false. Handlers should return immediately when it returns false.
func (b *Bot) guardAdmin(ctx *th.Context, m telego.Message) bool {
	if isAnonymousChatAdminPost(m) {
		return true
	}

	allowed, err := b.requireAdmin(ctx, m.Chat.ID, m.Chat.Type, userIDOf(m))
	if err != nil {
		b.logger.Error("checking admin rights", "chat_id", m.Chat.ID, "error", err)
		b.reply(ctx, m, "⚠️ Не удалось проверить права администратора, попробуйте позже.")
		return false
	}
	if !allowed {
		b.reply(ctx, m, "⛔ Эта команда доступна только администраторам чата.")
		return false
	}
	return true
}

// isAnonymousChatAdminPost reports whether m was sent by an anonymous group
// administrator posting on behalf of the chat itself. Telegram represents
// this by setting From to a fake placeholder user (GroupAnonymousBot) and
// SenderChat to the chat the message was sent in; only genuine chat admins
// can post this way, so it's safe to trust without the usual
// GetChatMember(userID) check, which would otherwise fail or misidentify
// the placeholder user as a non-admin and lock real admins out.
func isAnonymousChatAdminPost(m telego.Message) bool {
	return m.SenderChat != nil && m.SenderChat.ID == m.Chat.ID
}

// addKeywords adds words as keywords for the given scope, seeding every
// registered source as enabled if the scope has no explicit source
// configuration yet (so the bot works out of the box). It logs per-word
// failures and returns only the words that were actually added.
func (b *Bot) addKeywords(ctx context.Context, chatID int64, topicID int, words []string) []string {
	existingSources, err := b.store.ListSources(ctx, chatID, topicID)
	if err != nil {
		b.logger.Error("listing sources", "chat_id", chatID, "error", err)
		return nil
	}

	var added []string
	for _, w := range words {
		if err := b.store.AddKeyword(ctx, chatID, topicID, w); err != nil {
			b.logger.Error("adding keyword", "chat_id", chatID, "keyword", w, "error", err)
			continue
		}
		added = append(added, w)
	}

	if len(existingSources) == 0 && len(added) > 0 {
		for _, sourceName := range b.registry.Names() {
			if err := b.store.AddSource(ctx, chatID, topicID, sourceName); err != nil {
				b.logger.Error("seeding default sources", "chat_id", chatID, "source", sourceName, "error", err)
			}
		}
	}

	return added
}

func commandArgs(text string) []string {
	_, _, payload := tu.ParseCommandPayload(text)
	return strings.Fields(payload)
}

func (b *Bot) handleStart(ctx *th.Context, m telego.Message) error {
	b.reply(ctx, m, "👋 Я слежу за появлением новых уязвимостей по ключевым словам (nginx, iptables, nft и т.д.) в CVE (NVD) и БДУ ФСТЭК.\n\n"+helpText())
	return nil
}

func (b *Bot) handleHelp(ctx *th.Context, m telego.Message) error {
	b.reply(ctx, m, helpText())
	return nil
}

func helpText() string {
	var sb strings.Builder
	sb.WriteString("Настройки хранятся отдельно для каждого чата и, если в чате включены темы (топики), отдельно для каждой темы.\n\nКоманды:\n")
	for _, c := range commandDescriptions {
		fmt.Fprintf(&sb, "/%s — %s\n", c.name, c.description)
	}
	return sb.String()
}

func (b *Bot) handleListKeywords(ctx *th.Context, m telego.Message) error {
	chatID, topicID := m.Chat.ID, topicIDOf(m)
	keywords, err := b.store.ListKeywords(ctx, chatID, topicID)
	if err != nil {
		b.logger.Error("listing keywords", "chat_id", chatID, "error", err)
		b.reply(ctx, m, "⚠️ Не удалось получить список ключевых слов.")
		return nil
	}
	if len(keywords) == 0 {
		b.reply(ctx, m, "Ключевые слова не настроены. Добавьте их: /addkeyword nginx iptables nft")
		return nil
	}
	b.reply(ctx, m, "Ключевые слова:\n"+bulletList(keywords))
	return nil
}

func (b *Bot) handleAddKeyword(ctx *th.Context, m telego.Message) error {
	if !b.guardAdmin(ctx, m) {
		return nil
	}

	words := normalizeWords(commandArgs(m.Text))
	if len(words) == 0 {
		b.reply(ctx, m, "Использование: /addkeyword <слово> [слово2 ...]\nНапример: /addkeyword nginx iptables nft")
		return nil
	}

	chatID, topicID := m.Chat.ID, topicIDOf(m)

	added := b.addKeywords(ctx, chatID, topicID, words)
	if len(added) == 0 {
		b.reply(ctx, m, "⚠️ Не удалось добавить ключевые слова.")
		return nil
	}

	b.reply(ctx, m, "✅ Добавлены ключевые слова:\n"+bulletList(added))
	return nil
}

func (b *Bot) handleDelKeyword(ctx *th.Context, m telego.Message) error {
	if !b.guardAdmin(ctx, m) {
		return nil
	}

	words := normalizeWords(commandArgs(m.Text))
	if len(words) == 0 {
		b.reply(ctx, m, "Использование: /delkeyword <слово> [слово2 ...]")
		return nil
	}

	chatID, topicID := m.Chat.ID, topicIDOf(m)

	var removed, missing []string
	for _, w := range words {
		ok, err := b.store.RemoveKeyword(ctx, chatID, topicID, w)
		if err != nil {
			b.logger.Error("removing keyword", "chat_id", chatID, "keyword", w, "error", err)
			continue
		}
		if ok {
			removed = append(removed, w)
		} else {
			missing = append(missing, w)
		}
	}

	var sb strings.Builder
	if len(removed) > 0 {
		sb.WriteString("✅ Удалены ключевые слова:\n" + bulletList(removed))
	}
	if len(missing) > 0 {
		if sb.Len() > 0 {
			sb.WriteString("\n")
		}
		sb.WriteString("Не найдены: " + escapeJoin(missing))
	}
	if sb.Len() == 0 {
		sb.WriteString("Ничего не удалено.")
	}
	b.reply(ctx, m, sb.String())
	return nil
}

func (b *Bot) handleListSources(ctx *th.Context, m telego.Message) error {
	chatID, topicID := m.Chat.ID, topicIDOf(m)
	enabled, err := b.store.ListSources(ctx, chatID, topicID)
	if err != nil {
		b.logger.Error("listing sources", "chat_id", chatID, "error", err)
		b.reply(ctx, m, "⚠️ Не удалось получить список источников.")
		return nil
	}
	enabledSet := make(map[string]struct{}, len(enabled))
	for _, s := range enabled {
		enabledSet[s] = struct{}{}
	}

	names := b.registry.Names()
	sort.Strings(names)

	var sb strings.Builder
	sb.WriteString("Доступные базы уязвимостей:\n")
	for _, n := range names {
		mark := "⬜"
		if _, ok := enabledSet[n]; ok {
			mark = "✅"
		}
		fmt.Fprintf(&sb, "%s %s\n", mark, n)
	}
	sb.WriteString("\nВключить: /addsource <имя>\nОтключить: /delsource <имя>")
	b.reply(ctx, m, sb.String())
	return nil
}

func (b *Bot) handleAddSource(ctx *th.Context, m telego.Message) error {
	if !b.guardAdmin(ctx, m) {
		return nil
	}

	names := normalizeWords(commandArgs(m.Text))
	if len(names) == 0 {
		b.reply(ctx, m, "Использование: /addsource <имя> [имя2 ...]\nДоступные источники: "+escapeJoin(b.registry.Names()))
		return nil
	}

	chatID, topicID := m.Chat.ID, topicIDOf(m)

	var added, unknown []string
	for _, n := range names {
		if _, ok := b.registry.Get(n); !ok {
			unknown = append(unknown, n)
			continue
		}
		if err := b.store.AddSource(ctx, chatID, topicID, n); err != nil {
			b.logger.Error("adding source", "chat_id", chatID, "source", n, "error", err)
			continue
		}
		added = append(added, n)
	}

	var sb strings.Builder
	if len(added) > 0 {
		sb.WriteString("✅ Включены источники:\n" + bulletList(added))
	}
	if len(unknown) > 0 {
		if sb.Len() > 0 {
			sb.WriteString("\n")
		}
		fmt.Fprintf(&sb, "Неизвестные источники: %s\nДоступны: %s", escapeJoin(unknown), escapeJoin(b.registry.Names()))
	}
	b.reply(ctx, m, sb.String())
	return nil
}

func (b *Bot) handleDelSource(ctx *th.Context, m telego.Message) error {
	if !b.guardAdmin(ctx, m) {
		return nil
	}

	names := normalizeWords(commandArgs(m.Text))
	if len(names) == 0 {
		b.reply(ctx, m, "Использование: /delsource <имя> [имя2 ...]")
		return nil
	}

	chatID, topicID := m.Chat.ID, topicIDOf(m)

	var removed, missing []string
	for _, n := range names {
		ok, err := b.store.RemoveSource(ctx, chatID, topicID, n)
		if err != nil {
			b.logger.Error("removing source", "chat_id", chatID, "source", n, "error", err)
			continue
		}
		if ok {
			removed = append(removed, n)
		} else {
			missing = append(missing, n)
		}
	}

	var sb strings.Builder
	if len(removed) > 0 {
		sb.WriteString("✅ Отключены источники:\n" + bulletList(removed))
	}
	if len(missing) > 0 {
		if sb.Len() > 0 {
			sb.WriteString("\n")
		}
		sb.WriteString("Не были включены: " + escapeJoin(missing))
	}
	if sb.Len() == 0 {
		sb.WriteString("Ничего не отключено.")
	}
	b.reply(ctx, m, sb.String())
	return nil
}

func (b *Bot) handleStatus(ctx *th.Context, m telego.Message) error {
	chatID, topicID := m.Chat.ID, topicIDOf(m)

	keywords, err := b.store.ListKeywords(ctx, chatID, topicID)
	if err != nil {
		b.logger.Error("listing keywords", "chat_id", chatID, "error", err)
		b.reply(ctx, m, "⚠️ Не удалось получить конфигурацию.")
		return nil
	}
	enabled, err := b.store.ListSources(ctx, chatID, topicID)
	if err != nil {
		b.logger.Error("listing sources", "chat_id", chatID, "error", err)
		b.reply(ctx, m, "⚠️ Не удалось получить конфигурацию.")
		return nil
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "Chat ID: <code>%d</code>\n", chatID)
	if topicID != 0 {
		fmt.Fprintf(&sb, "Topic ID: <code>%d</code>\n", topicID)
	}
	sb.WriteString("\nКлючевые слова: ")
	if len(keywords) == 0 {
		sb.WriteString("нет")
	} else {
		sb.WriteString(escapeJoin(keywords))
	}
	sb.WriteString("\nИсточники: ")
	if len(enabled) == 0 {
		sb.WriteString("нет")
	} else {
		sb.WriteString(escapeJoin(enabled))
	}
	b.reply(ctx, m, sb.String())
	return nil
}

func (b *Bot) handleUnknownCommand(ctx *th.Context, m telego.Message) error {
	b.reply(ctx, m, "Неизвестная команда. /help — список команд.")
	return nil
}

func normalizeWords(words []string) []string {
	out := make([]string, 0, len(words))
	for _, w := range words {
		w = strings.ToLower(strings.TrimSpace(w))
		if w != "" {
			out = append(out, w)
		}
	}
	return out
}

// bulletList renders items as an HTML bullet list, one per line. Every item
// is HTML-escaped: callers pass user-controlled text (keywords, source
// names echoed back), and replies are always sent with ParseMode HTML.
func bulletList(items []string) string {
	var sb strings.Builder
	for _, item := range items {
		fmt.Fprintf(&sb, "• %s\n", html.EscapeString(item))
	}
	return strings.TrimRight(sb.String(), "\n")
}

// escapeJoin is strings.Join with ", ", but HTML-escaping each item first.
// Use it instead of strings.Join for any comma-separated list interpolated
// into an HTML-parse-mode reply.
func escapeJoin(items []string) string {
	escaped := make([]string, len(items))
	for i, item := range items {
		escaped[i] = html.EscapeString(item)
	}
	return strings.Join(escaped, ", ")
}
