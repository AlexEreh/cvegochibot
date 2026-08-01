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

	"github.com/alexereshkin/cvegochibot/internal/models"
	"github.com/alexereshkin/cvegochibot/internal/threatmodel"
)

const (
	cbThreatModelStart  = "tm:start"
	cbThreatModelRegen  = "tm:regen"
	cbThreatModelDelete = "tm:del"
	cbThreatModelAddKw  = "tm:addkw"
	cbThreatModelChains = "tm:chains"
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

const threatModelChainsGeneratingText = "⏳ Ищу цепочки атак среди найденных уязвимостей — это может занять до минуты…"

// threatModelChainsEmptyDataText is shown when there are no candidate
// vulnerabilities to analyze at all — distinct from "analyzed some, found
// no plausible chain" (threatModelChainsNoneFoundText), since this one
// means the LLM was never even called.
const threatModelChainsEmptyDataText = "🔗 Недостаточно данных для анализа цепочек: по ключевым словам этого чата" +
	" (включая блоки) пока ничего не найдено — см. /lookback."

const threatModelChainsNoneFoundText = "🔗 Среди найденных уязвимостей правдоподобных цепочек эксплуатации не обнаружено."

// maxChainCandidatesFromScope caps how many of a scope's matched
// vulnerabilities are gathered as attack-chain candidates, before they
// even reach threatmodel.GenerateChains's own cap.
// storage.SearchVulnerabilities returns newest-first, so this keeps the
// most recent (most likely still-relevant) matches.
const maxChainCandidatesFromScope = 40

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
			tu.InlineKeyboardRow(tu.InlineKeyboardButton("🔗 Цепочки атак").WithCallbackData(cbThreatModelChains)),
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

	case cbThreatModelChains:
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
		b.generateAttackChains(ctx, query, chatID, topicID, messageID)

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

// generateAttackChains handles cbThreatModelChains: gathers chatID/topicID's
// currently-matched vulnerabilities (the same set /lookback shows) as
// candidates, asks the LLM to identify plausible attack chains among them,
// and shows the result. Distinguishes "nothing to analyze" (no candidates
// at all — never calls the LLM) from "analyzed, found nothing" (LLM ran,
// found no plausible chain) with different messages, since they mean very
// different things to the person reading them.
func (b *Bot) generateAttackChains(ctx context.Context, query telego.CallbackQuery, chatID int64, topicID, messageID int) {
	description, profileOK, profileErr := b.store.GetThreatProfile(ctx, chatID, topicID)
	if decideChainsProfileOutcome(profileOK, profileErr) != actionChainsProceed {
		if profileErr != nil {
			b.logger.Error("reading threat profile", "chat_id", chatID, "error", profileErr)
		}
		b.answerCallback(ctx, query.ID, "⚠️ Профиль не найден, опишите заново через /threatmodel.", true)
		return
	}

	candidates, byKey, candidatesErr := b.chainCandidates(ctx, chatID, topicID)
	switch decideChainsCandidatesOutcome(candidatesErr, len(candidates)) {
	case actionChainsDataError:
		b.logger.Error("gathering attack chain candidates", "chat_id", chatID, "error", candidatesErr)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось собрать данные для анализа.", true)
		return
	case actionChainsEmptyData:
		b.answerCallback(ctx, query.ID, "", false)
		b.editMenu(ctx, chatID, messageID, threatModelChainsEmptyDataText,
			tu.InlineKeyboard(tu.InlineKeyboardRow(tu.InlineKeyboardButton("❌ Закрыть").WithCallbackData(cbThreatModelClose))))
		return
	}

	b.answerCallback(ctx, query.ID, "", false)
	b.editMenu(ctx, chatID, messageID, threatModelChainsGeneratingText, &telego.InlineKeyboardMarkup{InlineKeyboard: [][]telego.InlineKeyboardButton{}})

	result, err := b.threatModel.GenerateChains(ctx, description, candidates)
	if err != nil {
		b.logger.Error("generating attack chains", "chat_id", chatID, "error", err)
		b.editMenu(ctx, chatID, messageID, "⚠️ Не удалось проанализировать цепочки. Попробуйте позже: /threatmodel.", nil)
		return
	}

	text, kb := renderChainResult(result, byKey)
	b.editMenu(ctx, chatID, messageID, text, kb)
}

// chainsAction is what generateAttackChains should do next, given the
// result of one data-gathering step — split out as small pure functions
// below (mirroring decideThreatModelAction's established role for
// handleThreatModel) purely so the branching itself is unit-testable
// without a live telego.Bot, which the handler unavoidably needs for its
// actual SendMessage/EditMessageText/AnswerCallbackQuery calls (b.tg is a
// concrete *telego.Bot, not an interface — see internal/bot/bot.go — so
// nothing in this package can substitute a fake for it without a much
// larger refactor than a coverage-gap fix warrants).
type chainsAction int

const (
	actionChainsProceed chainsAction = iota
	actionChainsNoProfile
	actionChainsDataError
	actionChainsEmptyData
)

// decideChainsProfileOutcome is generateAttackChains' first branch: no
// saved profile, or a lookup error, means there's nothing to analyze.
func decideChainsProfileOutcome(profileOK bool, err error) chainsAction {
	if err != nil || !profileOK {
		return actionChainsNoProfile
	}
	return actionChainsProceed
}

// decideChainsCandidatesOutcome is generateAttackChains' second branch: a
// gathering error stops with an alert; zero candidates stops with a
// distinct "nothing to analyze" message (threatModelChainsEmptyDataText)
// without ever calling the LLM — kept separate from a gathering error
// because they mean very different things to the person reading them.
func decideChainsCandidatesOutcome(err error, candidateCount int) chainsAction {
	switch {
	case err != nil:
		return actionChainsDataError
	case candidateCount == 0:
		return actionChainsEmptyData
	default:
		return actionChainsProceed
	}
}

// chainCandidates gathers chatID/topicID's currently-matched vulnerabilities
// (the same set scopeSearchKeywords + SearchVulnerabilities produce for
// /lookback) as threatmodel.ChainCandidate values ready for GenerateChains,
// plus a GroupKey-keyed lookup of the full models.LookbackResult so
// renderChainResult can show a title/link for whichever ones GenerateChains
// says form a chain. Capped to maxChainCandidatesFromScope, keeping the
// newest matches (SearchVulnerabilities' own order).
func (b *Bot) chainCandidates(ctx context.Context, chatID int64, topicID int) ([]threatmodel.ChainCandidate, map[string]models.LookbackResult, error) {
	keywords, err := b.scopeSearchKeywords(ctx, chatID, topicID)
	if err != nil {
		return nil, nil, err
	}
	if len(keywords) == 0 {
		return nil, nil, nil
	}

	results, err := b.store.SearchVulnerabilities(ctx, chatID, topicID, keywords)
	if err != nil {
		return nil, nil, err
	}
	if len(results) > maxChainCandidatesFromScope {
		results = results[:maxChainCandidatesFromScope]
	}

	candidates := make([]threatmodel.ChainCandidate, len(results))
	byKey := make(map[string]models.LookbackResult, len(results))
	for i, r := range results {
		candidates[i] = threatmodel.ChainCandidate{GroupKey: r.GroupKey, Title: r.Title, Description: r.Description}
		byKey[r.GroupKey] = r
	}
	return candidates, byKey, nil
}

// Per-field caps applied to a single Chain before rendering. GenerateChains
// enforces count limits (threatmodel.maxChainsPerResult/maxKeysPerChain)
// but not per-field text length — the LLM has no enforced cap on how long
// Title/Summary/Impact prose is. Truncating each field here, before
// HTML-escaping, matches every other truncate() call site in this
// codebase (chainMemberLine below, lookbackLine, digestLine): never
// truncate an already-assembled HTML string, which risks cutting a tag in
// half — see renderChainResult's doc comment for why that matters.
const (
	maxChainTitleRunes   = 100
	maxChainSummaryRunes = 400
	maxChainImpactRunes  = 200
)

// maxLinkedURLRunes bounds how long a vulnerability's URL may be before
// chainMemberLine stops treating it as a link at all, falling back to
// plain text. A pathologically long URL would otherwise dominate a chain
// block's rendered size on its own; truncating a URL for display would
// just produce a shorter but equally non-clickable link, which is no
// better than omitting it — so this caps whether to link, not the URL
// string's content.
const maxLinkedURLRunes = 200

// maxChainMessageRunes caps the rendered chains message, leaving headroom
// under Telegram's ~4096-character message limit even after HTML-escaping
// inflates a few characters (<, >, &) into multi-character entities.
// Enforced structurally, never by truncating assembled HTML: whole chains
// are included only while the running total still fits (renderChainResult),
// and within a chain, whole member lines are included only while the
// block still fits (renderChainBlock) — degrading to "fewer chains/members
// shown" under a pathological input, never to a cut-off <a href="...> mid-
// tag that would make Telegram's HTML parse mode reject the whole message.
const maxChainMessageRunes = 3500

// renderChainResult renders GenerateChains's output as (text, keyboard).
// Each chain lists its constituent vulnerabilities as links back to their
// source entry (byKey — see chainCandidates), so the chain's claim is
// always traceable to the actual matched vulnerabilities it's built from,
// never just LLM prose with nothing to check it against.
func renderChainResult(result *threatmodel.ChainResult, byKey map[string]models.LookbackResult) (string, *telego.InlineKeyboardMarkup) {
	closeKb := tu.InlineKeyboard(tu.InlineKeyboardRow(tu.InlineKeyboardButton("❌ Закрыть").WithCallbackData(cbThreatModelClose)))

	if len(result.Chains) == 0 {
		return threatModelChainsNoneFoundText, closeKb
	}

	var sb strings.Builder
	runeLen := 0
	shown := 0
	for _, chain := range result.Chains {
		block := renderChainBlock(shown+1, chain, byKey)
		sep := ""
		if shown > 0 {
			sep = "\n\n"
		}
		add := len([]rune(sep)) + len([]rune(block))
		if shown > 0 && runeLen+add > maxChainMessageRunes {
			// A whole chain is dropped, never partially rendered — every
			// chain already appended stays complete, well-formed HTML.
			continue
		}
		sb.WriteString(sep)
		sb.WriteString(block)
		runeLen += add
		shown++
	}

	return sb.String(), closeKb
}

// renderChainBlock renders a single chain as one self-contained,
// well-formed HTML block. Member lines (each independently well-formed —
// see chainMemberLine) are appended one at a time and stop once the block
// would exceed maxChainMessageRunes on its own, so even a pathological
// chain (many members, each with a long title/URL) degrades to "fewer
// members shown," never to a truncated tag.
func renderChainBlock(index int, chain threatmodel.Chain, byKey map[string]models.LookbackResult) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "🔗 <b>Цепочка %d: %s</b>\n%s", index,
		html.EscapeString(truncate(chain.Title, maxChainTitleRunes)),
		html.EscapeString(truncate(chain.Summary, maxChainSummaryRunes)))
	if chain.Impact != "" {
		fmt.Fprintf(&sb, "\n<b>Итог:</b> %s", html.EscapeString(truncate(chain.Impact, maxChainImpactRunes)))
	}
	sb.WriteString("\nСостоит из:\n")

	shownMembers := 0
	for _, key := range chain.VulnerabilityKeys {
		line := chainMemberLine(key, byKey[key])
		if shownMembers > 0 && len([]rune(sb.String()))+len([]rune(line)) > maxChainMessageRunes {
			break
		}
		sb.WriteString(line)
		shownMembers++
	}
	return sb.String()
}

// chainMemberLine renders one constituent vulnerability of a chain,
// linking back to it and marking blacklisted/notified status exactly like
// lookbackLine does — a blacklisted match reaching a chain (chainCandidates
// doesn't filter blacklisted vulnerabilities out, matching /lookback's own
// "show it, marked, don't hide it" behavior) would otherwise look
// identical to a normal one. r missing from byKey (which shouldn't happen
// — VulnerabilityKeys is validated against the same candidate set byKey
// was built from — but isn't provably impossible if storage state changed
// between the two lookups) falls back to showing the bare group key.
func chainMemberLine(groupKey string, r models.LookbackResult) string {
	id := html.EscapeString(groupKey)
	if r.Title == "" {
		return fmt.Sprintf("• %s\n", id)
	}

	marker := "•"
	switch {
	case r.Blacklisted:
		marker = "🚫"
	case r.Notified:
		marker = "🔔"
	}

	title := html.EscapeString(truncate(r.Title, 80))
	if r.URL != "" && len([]rune(r.URL)) <= maxLinkedURLRunes {
		return fmt.Sprintf("%s <a href=\"%s\">%s</a> — %s\n", marker, html.EscapeString(r.URL), id, title)
	}
	return fmt.Sprintf("%s %s — %s\n", marker, id, title)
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
