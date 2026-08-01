package bot

import (
	"context"
	"fmt"
	"html"
	"sort"
	"strings"
	"time"

	"github.com/mymmrac/telego"
	th "github.com/mymmrac/telego/telegohandler"
	tu "github.com/mymmrac/telego/telegoutil"
)

type commandDescription struct {
	name        string
	description string
}

// commandDescriptions lists every user-facing command, in the order shown
// by /help and registered with Telegram's command menu. Every mutating
// *configuration* action (adding/removing a keyword, source, block,
// blacklist term, or changing the severity threshold) is button-only, via
// /settings — see menu.go, blocks.go, blacklist.go — so there is no
// text-command equivalent to list here. /import is the one deliberate
// exception (see export.go): a whole-scope backup/restore operation is a
// different kind of action from day-to-day tweaking, and Telegram document
// uploads don't fit the inline-button model anyway.
var commandDescriptions = []commandDescription{
	{"start", "Начало работы с ботом"},
	{"help", "Список команд"},
	{"keywords", "Показать ключевые слова этого чата/топика"},
	{"sources", "Показать доступные и включённые базы уязвимостей"},
	{"status", "Текущая конфигурация этого чата/топика"},
	{"settings", "Настройки кнопками"},
	{"lookback", "Найти все известные уязвимости по текущим ключевым словам"},
	{"threatmodel", "Сгенерировать модель нарушителя/угроз и ключевые слова по описанию инфраструктуры"},
	{"severity", "Показать текущий порог серьёзности (CVSS/severity) для уведомлений"},
	{"blocks", "Показать блоки — независимые наборы ключевых слов со своим порогом"},
	{"blacklist", "Показать чёрный список слов/фраз"},
	{"export", "Выгрузить настройки этого чата/темы в файл"},
	{"import", "Импортировать настройки из файла, полученного через /export"},
}

func (b *Bot) registerHandlers() {
	g := b.handler.BaseGroup()

	g.HandleMessage(b.handleStart, b.commandFor("start"))
	g.HandleMessage(b.handleHelp, b.commandFor("help"))
	g.HandleMessage(b.handleListKeywords, b.commandFor("keywords"))
	g.HandleMessage(b.handleListSources, b.commandFor("sources"))
	g.HandleMessage(b.handleStatus, b.commandFor("status"))
	g.HandleMessage(b.handleSettings, b.commandFor("settings"))
	g.HandleMessage(b.handleLookback, b.commandFor("lookback"))
	g.HandleMessage(b.handleThreatModel, b.commandFor("threatmodel"))
	g.HandleMessage(b.handleSeverity, b.commandFor("severity"))
	g.HandleMessage(b.handleListBlocks, b.commandFor("blocks"))
	g.HandleMessage(b.handleListBlacklist, b.commandFor("blacklist"))
	g.HandleMessage(b.handleExportSettings, b.commandFor("export"))
	g.HandleMessage(b.handleImportSettings, b.commandFor("import"))
	g.HandleMessage(b.handleUnknownCommand, th.AnyCommandToMe(b.username))
	g.HandleMessage(b.handlePendingMessage, th.Not(th.AnyCommand()))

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

func (b *Bot) handleStart(ctx *th.Context, m telego.Message) error {
	b.reply(ctx, m, "👋 Я слежу за появлением новых уязвимостей по ключевым словам (nginx, iptables, nft и т.д.) в CVE (NVD) и БДУ ФСТЭК.\n\n"+helpText())
	return nil
}

func (b *Bot) handleHelp(ctx *th.Context, m telego.Message) error {
	b.reply(ctx, m, helpText())
	return nil
}

// helpText is hand-written rather than generated from commandDescriptions
// (which still separately backs Telegram's own "/" autocomplete menu via
// SetCommands) — /help stays deliberately short and points at /settings as
// the one way to configure keywords/sources/severity/blocks/blacklist,
// rather than walking through every read-only command one by one.
func helpText() string {
	return "Настройки хранятся отдельно для каждого чата и, если в чате включены темы (топики), отдельно для каждой темы.\n\n" +
		"⚙️ Ключевые слова, источники, порог серьёзности, блоки и чёрный список настраиваются кнопками — /settings.\n\n" +
		"Другие команды:\n" +
		"/keywords — ключевые слова этого чата/темы\n" +
		"/sources — источники и статус их опроса\n" +
		"/severity — текущий порог серьёзности\n" +
		"/blocks — список блоков\n" +
		"/blacklist — чёрный список слов/фраз\n" +
		"/status — вся текущая конфигурация\n" +
		"/lookback — найти все уязвимости по текущим ключевым словам\n" +
		"/threatmodel — модель нарушителя/угроз и ключевые слова по описанию инфраструктуры\n" +
		"/export, /import — выгрузить/загрузить настройки файлом\n"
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
		b.reply(ctx, m, "Ключевые слова не настроены. Добавьте их через /settings.")
		return nil
	}
	b.reply(ctx, m, "Ключевые слова:\n"+bulletList(keywords))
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
		fmt.Fprintf(&sb, "%s %s (%s)\n", mark, displaySourceName(n), n)
	}
	sb.WriteString("\nСтатус опроса:\n" + b.providerStatusLines(ctx, names))
	sb.WriteString("\n\nВключить/отключить — через /settings.")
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
	severity, err := b.store.GetScopeSeverity(ctx, chatID, topicID)
	if err != nil {
		b.logger.Error("reading scope severity", "chat_id", chatID, "error", err)
		b.reply(ctx, m, "⚠️ Не удалось получить конфигурацию.")
		return nil
	}
	instantDisabled, err := b.store.GetScopeInstantDisabled(ctx, chatID, topicID)
	if err != nil {
		b.logger.Error("reading scope instant-disabled", "chat_id", chatID, "error", err)
		b.reply(ctx, m, "⚠️ Не удалось получить конфигурацию.")
		return nil
	}
	digestEnabled, digestLevel, err := b.store.GetScopeDigestSeverity(ctx, chatID, topicID)
	if err != nil {
		b.logger.Error("reading scope digest severity", "chat_id", chatID, "error", err)
		b.reply(ctx, m, "⚠️ Не удалось получить конфигурацию.")
		return nil
	}
	blocks, err := b.store.ListBlocks(ctx, chatID, topicID)
	if err != nil {
		b.logger.Error("listing blocks", "chat_id", chatID, "error", err)
		b.reply(ctx, m, "⚠️ Не удалось получить конфигурацию.")
		return nil
	}
	blacklist, err := b.store.ListBlacklist(ctx, chatID, topicID)
	if err != nil {
		b.logger.Error("listing blacklist", "chat_id", chatID, "error", err)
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
		sb.WriteString(escapeJoin(displaySourceNames(enabled)))
	}
	fmt.Fprintf(&sb, "\nПорог серьёзности: %s (дайджест: %s)", html.EscapeString(instantLabel(instantDisabled, severity)), html.EscapeString(digestLabel(digestEnabled, digestLevel)))
	if len(blocks) == 0 {
		sb.WriteString("\nБлоки: нет")
	} else {
		sb.WriteString("\n\n" + blocksListText(blocks))
	}
	if len(blacklist) == 0 {
		sb.WriteString("\n\nЧёрный список: нет")
	} else {
		sb.WriteString("\n\nЧёрный список:\n" + bulletList(blacklist))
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

// providerStatusLines renders one line per name showing when that provider
// last completed a poll, so an operator can tell "hasn't run yet" apart
// from "ran and found nothing" apart from a source that's silently and
// permanently failing (e.g. FSTEC without its TLS root CA configured,
// which fails every attempt with no user-visible symptom otherwise — see
// README's "БДУ ФСТЭК и TLS" section). If a source's last run is far
// enough in the past relative to how it fetches (a strictly-incremental
// source going quiet, or a full-redownload source that's overdue), that's
// visible here too.
func (b *Bot) providerStatusLines(ctx context.Context, names []string) string {
	var sb strings.Builder
	for i, name := range names {
		if i > 0 {
			sb.WriteString("\n")
		}
		lastRun, ran, err := b.store.ProviderLastRun(ctx, name)
		label := html.EscapeString(displaySourceName(name))
		switch {
		case err != nil:
			fmt.Fprintf(&sb, "• %s — не удалось получить статус", label)
		case !ran:
			fmt.Fprintf(&sb, "• %s — ещё ни разу не опрошен", label)
		default:
			fmt.Fprintf(&sb, "• %s — опрошен %s", label, humanizeSince(lastRun))
		}
	}
	return sb.String()
}

// humanizeSince renders how long ago t was, in Russian, coarsely (minutes
// up to an hour, hours up to a day, days beyond that) — precision doesn't
// matter here, only "did this run recently or is it stuck".
func humanizeSince(t time.Time) string {
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "меньше минуты назад"
	case d < time.Hour:
		return fmt.Sprintf("%d мин. назад", int(d/time.Minute))
	case d < 24*time.Hour:
		return fmt.Sprintf("%d ч. назад", int(d/time.Hour))
	default:
		return fmt.Sprintf("%d дн. назад", int(d/(24*time.Hour)))
	}
}
