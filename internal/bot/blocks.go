// /severity, /blocks: per-scope CVSS/severity filtering, so a chat isn't
// flooded with low-impact matches ("мелочь"), plus optional named blocks —
// independent keyword/phrase groups each with their own threshold, layered
// on top of the scope's default keyword set. Both commands are read-only;
// every mutation (setting the threshold, creating/deleting a block, editing
// its keywords) is button-only via /settings — see the "--- /settings
// inline UI" sections below.
package bot

import (
	"context"
	"errors"
	"fmt"
	"html"
	"strconv"
	"strings"

	"github.com/mymmrac/telego"
	th "github.com/mymmrac/telego/telegohandler"
	tu "github.com/mymmrac/telego/telegoutil"

	"github.com/alexereshkin/cvegochibot/internal/models"
	"github.com/alexereshkin/cvegochibot/internal/textutil"
)

const (
	cbSeverity           = "s:sev"
	cbSeveritySet        = "s:sev:set:"  // + level int
	cbSeverityInstantOff = "s:sev:ioff"  // no param — turns instant notifications off
	cbSeverityDigestOff  = "s:sev:doff"  // no param — turns digest off
	cbSeverityDigestSet  = "s:sev:dset:" // + level int — turns digest on at this level

	cbBlocks          = "s:blk"
	cbBlockNew        = "s:blk:new"
	cbBlockView       = "s:blk:v:"      // + block index
	cbBlockDel        = "s:blk:del:"    // + block index
	cbBlockKwAdd      = "s:blk:kw:add:" // + block index
	cbBlockKwDel      = "s:blk:kw:del:" // + "blockIndex:kwIndex"
	cbBlockSevSet     = "s:blk:sev:"    // + "blockIndex:level"
	cbBlockInstantOff = "s:blk:ioff:"   // + block index
	cbBlockDigestOff  = "s:blk:doff:"   // + block index
	cbBlockDigestSet  = "s:blk:dsev:"   // + "blockIndex:level"
	cbBlockBl         = "s:blk:bl:"     // + block index — block's own blacklist submenu
	cbBlockBlAdd      = "s:blk:bl:add:" // + block index
	cbBlockBlDel      = "s:blk:bl:del:" // + "blockIndex:termIndex"
)

// severityLevels is every selectable threshold, in ascending order, for
// rendering as a row of preset buttons.
var severityLevels = []models.SeverityLevel{
	models.SeverityAny, models.SeverityLow, models.SeverityMedium, models.SeverityHigh, models.SeverityCritical,
}

// digestLabel renders a digest threshold for display: "Выключен" when not
// enabled (level is meaningless in that case), otherwise the level's own
// label — used everywhere a digest threshold is shown as a single string
// (handleSeverity, blocksListText, blockDetailView's header, /status).
func digestLabel(enabled bool, level models.SeverityLevel) string {
	if !enabled {
		return "Выключен"
	}
	return level.String()
}

// instantLabel is digestLabel's instant-threshold counterpart: "Выключены"
// when disabled (level is meaningless in that case), otherwise the level's
// own label.
func instantLabel(disabled bool, level models.SeverityLevel) string {
	if disabled {
		return "Выключены"
	}
	return level.String()
}

func (b *Bot) handleSeverity(ctx *th.Context, m telego.Message) error {
	chatID, topicID := m.Chat.ID, topicIDOf(m)
	level, err := b.store.GetScopeSeverity(ctx, chatID, topicID)
	if err != nil {
		b.logger.Error("reading scope severity", "chat_id", chatID, "error", err)
		b.reply(ctx, m, "⚠️ Не удалось получить порог серьёзности.")
		return nil
	}
	instantDisabled, err := b.store.GetScopeInstantDisabled(ctx, chatID, topicID)
	if err != nil {
		b.logger.Error("reading scope instant-disabled", "chat_id", chatID, "error", err)
		b.reply(ctx, m, "⚠️ Не удалось получить порог серьёзности.")
		return nil
	}
	digestEnabled, digestLevel, err := b.store.GetScopeDigestSeverity(ctx, chatID, topicID)
	if err != nil {
		b.logger.Error("reading scope digest severity", "chat_id", chatID, "error", err)
		b.reply(ctx, m, "⚠️ Не удалось получить порог серьёзности.")
		return nil
	}
	b.reply(ctx, m, fmt.Sprintf(
		"Текущий порог серьёзности для основного набора ключевых слов:\n🔔 Мгновенно: <b>%s</b>\n📋 Дайджест: <b>%s</b>\n\nИзменить — через /settings.",
		html.EscapeString(instantLabel(instantDisabled, level)), html.EscapeString(digestLabel(digestEnabled, digestLevel))))
	return nil
}

func (b *Bot) handleListBlocks(ctx *th.Context, m telego.Message) error {
	chatID, topicID := m.Chat.ID, topicIDOf(m)
	blocks, err := b.store.ListBlocks(ctx, chatID, topicID)
	if err != nil {
		b.logger.Error("listing blocks", "chat_id", chatID, "error", err)
		b.reply(ctx, m, "⚠️ Не удалось получить список блоков.")
		return nil
	}
	b.reply(ctx, m, blocksListText(blocks))
	return nil
}

// blocksListText renders /blocks and the /settings blocks menu's shared
// summary: every block with its threshold and keyword count.
func blocksListText(blocks []models.Block) string {
	if len(blocks) == 0 {
		return "Блоки не настроены — это независимые наборы ключевых слов/фраз со своим порогом серьёзности, отдельным от основного набора.\n\nСоздать — через /settings."
	}
	var sb strings.Builder
	sb.WriteString("Блоки:\n")
	for _, blk := range blocks {
		fmt.Fprintf(&sb, "\n🔹 <b>%s</b> — мгновенно: %s, дайджест: %s, чёрный список блока: %d\n",
			html.EscapeString(blk.Name), html.EscapeString(instantLabel(blk.InstantDisabled, blk.MinSeverity)), html.EscapeString(digestLabel(blk.DigestEnabled, blk.DigestMinSeverity)), len(blk.Blacklist))
		if len(blk.Keywords) == 0 {
			sb.WriteString("(без ключевых слов)\n")
		} else {
			sb.WriteString(bulletList(blk.Keywords) + "\n")
		}
	}
	sb.WriteString("\nСоздать, удалить, настроить ключевые слова и порог — через /settings.")
	return sb.String()
}

// --- /settings inline UI: severity threshold ---

// severityButtonLabel renders an instant-threshold preset button. Mirrors
// digestSeverityButtonLabel: a preset only reads as "current" when instant
// notifications are actually enabled — otherwise none of the five presets
// should show ✅ even if current happens to equal lvl, since that value is
// meaningless while disabled (see instantLabel).
func severityButtonLabel(lvl, current models.SeverityLevel, disabled bool) string {
	mark := "⬜"
	if !disabled && lvl == current {
		mark = "✅"
	}
	return mark + " " + lvl.String()
}

// instantOffButtonLabel renders the "instant disabled" option alongside
// the severity presets in an instant-threshold row — mirrors
// digestOffButtonLabel.
func instantOffButtonLabel(disabled bool) string {
	if disabled {
		return "✅ 🚫 Выключены"
	}
	return "⬜ 🚫 Выключены"
}

// digestSeverityButtonLabel is severityButtonLabel's digest-threshold
// counterpart: a preset only reads as "current" when digest is actually
// enabled — otherwise none of the five presets should show ✅ even if
// digestLevel happens to equal lvl, since that value is meaningless while
// disabled (see digestLabel).
func digestSeverityButtonLabel(lvl models.SeverityLevel, enabled bool, digestLevel models.SeverityLevel) string {
	mark := "⬜"
	if enabled && lvl == digestLevel {
		mark = "✅"
	}
	return mark + " " + lvl.String()
}

// digestOffButtonLabel renders the "digest disabled" option alongside the
// severity presets in a digest-threshold row.
func digestOffButtonLabel(enabled bool) string {
	if !enabled {
		return "✅ 🚫 Выключен"
	}
	return "⬜ 🚫 Выключен"
}

func (b *Bot) severityMenuView(ctx context.Context, chatID int64, topicID int) (string, *telego.InlineKeyboardMarkup, error) {
	level, err := b.store.GetScopeSeverity(ctx, chatID, topicID)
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

	text := fmt.Sprintf(
		"🔔 <b>Мгновенно</b>: %s\n📋 <b>Дайджест</b>: %s\n\n"+
			"Уязвимости ниже мгновенного порога, но не ниже порога дайджеста, попадают в дайджест вместо мгновенного уведомления. "+
			"Уязвимости ниже обоих порогов не теряются — они всё равно доступны через /lookback.",
		html.EscapeString(instantLabel(instantDisabled, level)), html.EscapeString(digestLabel(digestEnabled, digestLevel)))

	rows := make([][]telego.InlineKeyboardButton, 0, 2*len(severityLevels)+4)
	rows = append(rows, tu.InlineKeyboardRow(tu.InlineKeyboardButton("🔔 "+instantOffButtonLabel(instantDisabled)).WithCallbackData(cbSeverityInstantOff)))
	for _, lvl := range severityLevels {
		rows = append(rows, tu.InlineKeyboardRow(
			tu.InlineKeyboardButton("🔔 "+severityButtonLabel(lvl, level, instantDisabled)).WithCallbackData(cbSeveritySet+strconv.Itoa(int(lvl))),
		))
	}
	rows = append(rows, tu.InlineKeyboardRow(tu.InlineKeyboardButton("📋 "+digestOffButtonLabel(digestEnabled)).WithCallbackData(cbSeverityDigestOff)))
	for _, lvl := range severityLevels {
		rows = append(rows, tu.InlineKeyboardRow(
			tu.InlineKeyboardButton("📋 "+digestSeverityButtonLabel(lvl, digestEnabled, digestLevel)).WithCallbackData(cbSeverityDigestSet+strconv.Itoa(int(lvl))),
		))
	}
	rows = append(rows, tu.InlineKeyboardRow(tu.InlineKeyboardButton("⬅ Назад").WithCallbackData(cbMenu)))
	return text, tu.InlineKeyboard(rows...), nil
}

func (b *Bot) refreshSeverityMenu(ctx context.Context, chatID int64, topicID, messageID int) error {
	text, kb, err := b.severityMenuView(ctx, chatID, topicID)
	if err != nil {
		return err
	}
	b.editMenu(ctx, chatID, messageID, text, kb)
	return nil
}

func (b *Bot) showSeverityMenu(ctx context.Context, query telego.CallbackQuery, chatID int64, topicID, messageID int) {
	if err := b.refreshSeverityMenu(ctx, chatID, topicID, messageID); err != nil {
		b.logger.Error("building severity menu", "chat_id", chatID, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось загрузить меню.", true)
		return
	}
	b.answerCallback(ctx, query.ID, "", false)
}

// setSeverityLevel handles both picking an instant-threshold preset and
// (see cbSeverityInstantOff's counterpart on the block side) implicitly
// re-enabling instant notifications if they were off — choosing a preset
// is an unambiguous "I want instant notifications at this level" action,
// so it doesn't make sense to require a separate step to turn instant back
// on first.
func (b *Bot) setSeverityLevel(ctx context.Context, query telego.CallbackQuery, chatID int64, topicID, messageID int, levelStr string) {
	n, err := strconv.Atoi(levelStr)
	if err != nil {
		b.answerCallback(ctx, query.ID, "", false)
		return
	}
	level := models.SeverityLevel(n)
	if err := b.store.SetScopeSeverity(ctx, chatID, topicID, level); err != nil {
		b.logger.Error("setting scope severity", "chat_id", chatID, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось изменить порог.", true)
		return
	}
	if err := b.store.SetScopeInstantDisabled(ctx, chatID, topicID, false); err != nil {
		b.logger.Error("re-enabling scope instant notifications", "chat_id", chatID, "error", err)
	}
	if err := b.refreshSeverityMenu(ctx, chatID, topicID, messageID); err != nil {
		b.logger.Error("building severity menu", "chat_id", chatID, "error", err)
	}
	b.answerCallback(ctx, query.ID, "Порог: "+level.String(), false)
}

func (b *Bot) setSeverityInstantOff(ctx context.Context, query telego.CallbackQuery, chatID int64, topicID, messageID int) {
	if err := b.store.SetScopeInstantDisabled(ctx, chatID, topicID, true); err != nil {
		b.logger.Error("disabling scope instant notifications", "chat_id", chatID, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось изменить порог.", true)
		return
	}
	if err := b.refreshSeverityMenu(ctx, chatID, topicID, messageID); err != nil {
		b.logger.Error("building severity menu", "chat_id", chatID, "error", err)
	}
	b.answerCallback(ctx, query.ID, "Мгновенные уведомления выключены", false)
}

func (b *Bot) setSeverityDigestOff(ctx context.Context, query telego.CallbackQuery, chatID int64, topicID, messageID int) {
	if err := b.store.SetScopeDigestSeverity(ctx, chatID, topicID, false, models.SeverityAny); err != nil {
		b.logger.Error("disabling scope digest severity", "chat_id", chatID, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось изменить порог дайджеста.", true)
		return
	}
	if err := b.refreshSeverityMenu(ctx, chatID, topicID, messageID); err != nil {
		b.logger.Error("building severity menu", "chat_id", chatID, "error", err)
	}
	b.answerCallback(ctx, query.ID, "Дайджест выключен", false)
}

func (b *Bot) setSeverityDigestLevel(ctx context.Context, query telego.CallbackQuery, chatID int64, topicID, messageID int, levelStr string) {
	n, err := strconv.Atoi(levelStr)
	if err != nil {
		b.answerCallback(ctx, query.ID, "", false)
		return
	}
	level := models.SeverityLevel(n)
	if err := b.store.SetScopeDigestSeverity(ctx, chatID, topicID, true, level); err != nil {
		b.logger.Error("setting scope digest severity", "chat_id", chatID, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось изменить порог дайджеста.", true)
		return
	}
	if err := b.refreshSeverityMenu(ctx, chatID, topicID, messageID); err != nil {
		b.logger.Error("building severity menu", "chat_id", chatID, "error", err)
	}
	b.answerCallback(ctx, query.ID, "Дайджест: "+level.String(), false)
}

// --- /settings inline UI: blocks ---

func (b *Bot) blocksMenuView(ctx context.Context, chatID int64, topicID int) (string, *telego.InlineKeyboardMarkup, error) {
	blocks, err := b.store.ListBlocks(ctx, chatID, topicID)
	if err != nil {
		return "", nil, err
	}

	text := "🎯 <b>Блоки</b> — независимые наборы ключевых слов/фраз со своим порогом серьёзности."
	if len(blocks) == 0 {
		text += "\n\nБлоков пока нет."
	}

	var rows [][]telego.InlineKeyboardButton
	for i, blk := range blocks {
		label := fmt.Sprintf("%s (%d, %s)", blk.Name, len(blk.Keywords), blk.MinSeverity.String())
		rows = append(rows, tu.InlineKeyboardRow(tu.InlineKeyboardButton(label).WithCallbackData(cbBlockView+strconv.Itoa(i))))
	}
	rows = append(rows,
		tu.InlineKeyboardRow(tu.InlineKeyboardButton("➕ Новый блок").WithCallbackData(cbBlockNew)),
		tu.InlineKeyboardRow(tu.InlineKeyboardButton("⬅ Назад").WithCallbackData(cbMenu)),
	)
	return text, tu.InlineKeyboard(rows...), nil
}

func (b *Bot) refreshBlocksMenu(ctx context.Context, chatID int64, topicID, messageID int) error {
	text, kb, err := b.blocksMenuView(ctx, chatID, topicID)
	if err != nil {
		return err
	}
	b.editMenu(ctx, chatID, messageID, text, kb)
	return nil
}

func (b *Bot) showBlocksMenu(ctx context.Context, query telego.CallbackQuery, chatID int64, topicID, messageID int) {
	if err := b.refreshBlocksMenu(ctx, chatID, topicID, messageID); err != nil {
		b.logger.Error("building blocks menu", "chat_id", chatID, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось загрузить меню.", true)
		return
	}
	b.answerCallback(ctx, query.ID, "", false)
}

// blockDetailView renders a single block's management screen: its
// keywords (tap to delete), an "add" button, a row of severity presets,
// and delete-block/back buttons. idx is the block's position in its
// scope's ListBlocks result, baked into every button's callback_data so
// the handler can re-resolve which block a later tap refers to.
func blockDetailView(idx int, blk models.Block) (string, *telego.InlineKeyboardMarkup) {
	var sb strings.Builder
	fmt.Fprintf(&sb, "🔹 <b>%s</b>\n🔔 Мгновенно: %s\n📋 Дайджест: %s\n",
		html.EscapeString(blk.Name), html.EscapeString(instantLabel(blk.InstantDisabled, blk.MinSeverity)), html.EscapeString(digestLabel(blk.DigestEnabled, blk.DigestMinSeverity)))
	if len(blk.Keywords) == 0 {
		sb.WriteString("\nКлючевых слов нет.")
	} else {
		sb.WriteString("\nКлючевые слова (нажмите, чтобы удалить):")
	}

	rows := make([][]telego.InlineKeyboardButton, 0, len(blk.Keywords)+8) // + add-keyword, instant-off, instant-severity, digest-off, digest-severity, blacklist, delete, back rows
	for j, kw := range blk.Keywords {
		rows = append(rows, tu.InlineKeyboardRow(
			tu.InlineKeyboardButton("❌ "+kw).WithCallbackData(fmt.Sprintf("%s%d:%d", cbBlockKwDel, idx, j)),
		))
	}
	rows = append(rows, tu.InlineKeyboardRow(tu.InlineKeyboardButton("➕ Добавить слово/фразу").WithCallbackData(cbBlockKwAdd+strconv.Itoa(idx))))

	rows = append(rows, tu.InlineKeyboardRow(
		tu.InlineKeyboardButton("🔔 "+instantOffButtonLabel(blk.InstantDisabled)).WithCallbackData(cbBlockInstantOff+strconv.Itoa(idx)),
	))
	sevRow := make([]telego.InlineKeyboardButton, 0, len(severityLevels))
	for _, lvl := range severityLevels {
		sevRow = append(sevRow, tu.InlineKeyboardButton("🔔 "+severityButtonLabel(lvl, blk.MinSeverity, blk.InstantDisabled)).
			WithCallbackData(fmt.Sprintf("%s%d:%d", cbBlockSevSet, idx, int(lvl))))
	}
	rows = append(rows, sevRow)

	rows = append(rows, tu.InlineKeyboardRow(
		tu.InlineKeyboardButton("📋 "+digestOffButtonLabel(blk.DigestEnabled)).WithCallbackData(cbBlockDigestOff+strconv.Itoa(idx)),
	))
	digestRow := make([]telego.InlineKeyboardButton, 0, len(severityLevels))
	for _, lvl := range severityLevels {
		digestRow = append(digestRow, tu.InlineKeyboardButton("📋 "+digestSeverityButtonLabel(lvl, blk.DigestEnabled, blk.DigestMinSeverity)).
			WithCallbackData(fmt.Sprintf("%s%d:%d", cbBlockDigestSet, idx, int(lvl))))
	}
	rows = append(rows, digestRow)

	rows = append(rows,
		tu.InlineKeyboardRow(tu.InlineKeyboardButton(fmt.Sprintf("🚫 Чёрный список блока (%d)", len(blk.Blacklist))).WithCallbackData(cbBlockBl+strconv.Itoa(idx))),
		tu.InlineKeyboardRow(tu.InlineKeyboardButton("🗑 Удалить блок").WithCallbackData(cbBlockDel+strconv.Itoa(idx))),
		tu.InlineKeyboardRow(tu.InlineKeyboardButton("⬅ Назад").WithCallbackData(cbBlocks)),
	)
	return sb.String(), tu.InlineKeyboard(rows...)
}

// blockByIndex resolves idx (a position in ListBlocks, as baked into a
// button's callback_data when the menu was rendered) back to a block. ok
// is false if the list has since changed and idx is no longer valid —
// callers fall back to refreshing the parent list rather than erroring,
// the same eventual-consistency handling as keyword deletion by index.
func (b *Bot) blockByIndex(ctx context.Context, chatID int64, topicID, idx int) (models.Block, bool, error) {
	blocks, err := b.store.ListBlocks(ctx, chatID, topicID)
	if err != nil {
		return models.Block{}, false, err
	}
	if idx < 0 || idx >= len(blocks) {
		return models.Block{}, false, nil
	}
	return blocks[idx], true, nil
}

func (b *Bot) showBlockDetail(ctx context.Context, query telego.CallbackQuery, chatID int64, topicID, messageID, idx int) {
	blk, ok, err := b.blockByIndex(ctx, chatID, topicID, idx)
	if err != nil {
		b.logger.Error("loading block", "chat_id", chatID, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось загрузить блок.", true)
		return
	}
	if !ok {
		b.showBlocksMenu(ctx, query, chatID, topicID, messageID)
		return
	}
	text, kb := blockDetailView(idx, blk)
	b.editMenu(ctx, chatID, messageID, text, kb)
	b.answerCallback(ctx, query.ID, "", false)
}

func (b *Bot) startNewBlock(ctx context.Context, query telego.CallbackQuery, chatID int64, topicID, messageID int) {
	b.setPending(pendingKey{chatID: chatID, topicID: topicID, userID: query.From.ID}, pendingNewBlockName)
	cancelKb := tu.InlineKeyboard(tu.InlineKeyboardRow(tu.InlineKeyboardButton("❌ Отмена").WithCallbackData(cbBlocks)))
	b.editMenu(ctx, chatID, messageID, "✍️ Отправьте имя нового блока одним сообщением (например: critical-only).", cancelKb)
	b.answerCallback(ctx, query.ID, "", false)
}

func (b *Bot) handlePendingNewBlockName(ctx *th.Context, m telego.Message, key pendingKey) {
	name := strings.TrimSpace(m.Text)
	if name == "" {
		b.reply(ctx, m, "Не нашёл имени. Откройте /settings и попробуйте снова.")
		return
	}
	if err := b.store.AddBlock(ctx, key.chatID, key.topicID, name); err != nil {
		if errors.Is(err, models.ErrBlockExists) {
			b.reply(ctx, m, fmt.Sprintf("⚠️ Блок «%s» уже существует.", html.EscapeString(name)))
			return
		}
		b.logger.Error("adding block", "chat_id", key.chatID, "error", err)
		b.reply(ctx, m, "⚠️ Не удалось создать блок.")
		return
	}

	summary := fmt.Sprintf("✅ Блок «%s» создан (порог по умолчанию: любой).", html.EscapeString(name))
	text, kb, err := b.blocksMenuView(ctx, key.chatID, key.topicID)
	if err != nil {
		b.logger.Error("building blocks menu", "chat_id", key.chatID, "error", err)
		b.reply(ctx, m, summary)
		return
	}
	reply := tu.Message(tu.ID(key.chatID), summary+"\n\n"+text).WithParseMode(telego.ModeHTML).WithReplyMarkup(kb)
	if key.topicID != 0 {
		reply = reply.WithMessageThreadID(key.topicID)
	}
	if _, err := ctx.Bot().SendMessage(ctx, reply); err != nil {
		b.logger.Error("sending blocks menu", "chat_id", key.chatID, "error", err)
	}
}

func (b *Bot) deleteBlockByIndex(ctx context.Context, query telego.CallbackQuery, chatID int64, topicID, messageID, idx int) {
	blk, ok, err := b.blockByIndex(ctx, chatID, topicID, idx)
	if err != nil {
		b.logger.Error("loading block", "chat_id", chatID, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось удалить блок.", true)
		return
	}
	if !ok {
		b.showBlocksMenu(ctx, query, chatID, topicID, messageID)
		return
	}
	if _, err := b.store.DeleteBlock(ctx, chatID, topicID, blk.Name); err != nil {
		b.logger.Error("deleting block", "chat_id", chatID, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось удалить блок.", true)
		return
	}
	if err := b.refreshBlocksMenu(ctx, chatID, topicID, messageID); err != nil {
		b.logger.Error("building blocks menu", "chat_id", chatID, "error", err)
	}
	b.answerCallback(ctx, query.ID, "Удалён: "+blk.Name, false)
}

func (b *Bot) startBlockKeywordAdd(ctx context.Context, query telego.CallbackQuery, chatID int64, topicID, messageID, idx int) {
	blk, ok, err := b.blockByIndex(ctx, chatID, topicID, idx)
	if err != nil {
		b.logger.Error("loading block", "chat_id", chatID, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось загрузить блок.", true)
		return
	}
	if !ok {
		b.showBlocksMenu(ctx, query, chatID, topicID, messageID)
		return
	}

	b.setPendingBlockKeyword(pendingKey{chatID: chatID, topicID: topicID, userID: query.From.ID}, idx)
	cancelKb := tu.InlineKeyboard(tu.InlineKeyboardRow(tu.InlineKeyboardButton("❌ Отмена").WithCallbackData(cbBlockView + strconv.Itoa(idx))))
	b.editMenu(ctx, chatID, messageID,
		fmt.Sprintf("✍️ Отправьте ключевые слова/фразы для блока «%s» одним сообщением. Многословную фразу — в кавычках.", html.EscapeString(blk.Name)),
		cancelKb)
	b.answerCallback(ctx, query.ID, "", false)
}

func (b *Bot) handlePendingBlockKeyword(ctx *th.Context, m telego.Message, key pendingKey, blockIndex int) {
	blk, ok, err := b.blockByIndex(ctx, key.chatID, key.topicID, blockIndex)
	if err != nil {
		b.logger.Error("loading block", "chat_id", key.chatID, "error", err)
		b.reply(ctx, m, "⚠️ Не удалось загрузить блок.")
		return
	}
	if !ok {
		b.reply(ctx, m, "Блок не найден (возможно, его удалили). Откройте /settings и попробуйте снова.")
		return
	}

	words := textutil.NormalizeWords(textutil.SplitPhrases(m.Text))
	if len(words) == 0 {
		b.reply(ctx, m, "Не нашёл ни одного слова. Откройте /settings и попробуйте снова.")
		return
	}

	var added []string
	for _, w := range words {
		ok, err := b.store.AddBlockKeyword(ctx, key.chatID, key.topicID, blk.Name, w)
		if err != nil {
			b.logger.Error("adding block keyword", "chat_id", key.chatID, "block", blk.Name, "keyword", w, "error", err)
			continue
		}
		if ok {
			added = append(added, w)
		}
	}
	if len(added) == 0 {
		b.reply(ctx, m, "⚠️ Не удалось добавить ключевые слова.")
		return
	}

	summary := fmt.Sprintf("✅ В блок «%s» добавлены ключевые слова:\n%s", html.EscapeString(blk.Name), bulletList(added))
	updated, ok, err := b.blockByIndex(ctx, key.chatID, key.topicID, blockIndex)
	if err != nil || !ok {
		b.reply(ctx, m, summary)
		return
	}
	text, kb := blockDetailView(blockIndex, updated)
	reply := tu.Message(tu.ID(key.chatID), summary+"\n\n"+text).WithParseMode(telego.ModeHTML).WithReplyMarkup(kb)
	if key.topicID != 0 {
		reply = reply.WithMessageThreadID(key.topicID)
	}
	if _, err := ctx.Bot().SendMessage(ctx, reply); err != nil {
		b.logger.Error("sending block detail", "chat_id", key.chatID, "error", err)
	}
}

func (b *Bot) deleteBlockKeywordByIndex(ctx context.Context, query telego.CallbackQuery, chatID int64, topicID, messageID, blockIdx, kwIdx int) {
	blk, ok, err := b.blockByIndex(ctx, chatID, topicID, blockIdx)
	if err != nil {
		b.logger.Error("loading block", "chat_id", chatID, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось удалить.", true)
		return
	}
	if !ok || kwIdx < 0 || kwIdx >= len(blk.Keywords) {
		b.showBlocksMenu(ctx, query, chatID, topicID, messageID)
		return
	}

	removed := blk.Keywords[kwIdx]
	if _, err := b.store.RemoveBlockKeyword(ctx, chatID, topicID, blk.Name, removed); err != nil {
		b.logger.Error("removing block keyword", "chat_id", chatID, "block", blk.Name, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось удалить.", true)
		return
	}

	updated, ok, err := b.blockByIndex(ctx, chatID, topicID, blockIdx)
	if err != nil || !ok {
		b.answerCallback(ctx, query.ID, "Удалено: "+removed, false)
		return
	}
	text, kb := blockDetailView(blockIdx, updated)
	b.editMenu(ctx, chatID, messageID, text, kb)
	b.answerCallback(ctx, query.ID, "Удалено: "+removed, false)
}

func (b *Bot) setBlockSeverityByIndex(ctx context.Context, query telego.CallbackQuery, chatID int64, topicID, messageID, blockIdx, levelInt int) {
	blk, ok, err := b.blockByIndex(ctx, chatID, topicID, blockIdx)
	if err != nil {
		b.logger.Error("loading block", "chat_id", chatID, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось изменить порог.", true)
		return
	}
	if !ok {
		b.showBlocksMenu(ctx, query, chatID, topicID, messageID)
		return
	}

	level := models.SeverityLevel(levelInt)
	if _, err := b.store.SetBlockSeverity(ctx, chatID, topicID, blk.Name, level); err != nil {
		b.logger.Error("setting block severity", "chat_id", chatID, "block", blk.Name, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось изменить порог.", true)
		return
	}
	// Picking a preset implicitly re-enables instant notifications if they
	// were off — see setSeverityLevel's doc comment for the same reasoning
	// on the default-set side.
	if _, err := b.store.SetBlockInstantDisabled(ctx, chatID, topicID, blk.Name, false); err != nil {
		b.logger.Error("re-enabling block instant notifications", "chat_id", chatID, "block", blk.Name, "error", err)
	}

	updated, ok, err := b.blockByIndex(ctx, chatID, topicID, blockIdx)
	if err != nil || !ok {
		b.answerCallback(ctx, query.ID, "Порог: "+level.String(), false)
		return
	}
	text, kb := blockDetailView(blockIdx, updated)
	b.editMenu(ctx, chatID, messageID, text, kb)
	b.answerCallback(ctx, query.ID, "Порог: "+level.String(), false)
}

func (b *Bot) setBlockInstantOffByIndex(ctx context.Context, query telego.CallbackQuery, chatID int64, topicID, messageID, blockIdx int) {
	blk, ok, err := b.blockByIndex(ctx, chatID, topicID, blockIdx)
	if err != nil {
		b.logger.Error("loading block", "chat_id", chatID, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось изменить порог.", true)
		return
	}
	if !ok {
		b.showBlocksMenu(ctx, query, chatID, topicID, messageID)
		return
	}

	if _, err := b.store.SetBlockInstantDisabled(ctx, chatID, topicID, blk.Name, true); err != nil {
		b.logger.Error("disabling block instant notifications", "chat_id", chatID, "block", blk.Name, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось изменить порог.", true)
		return
	}

	updated, ok, err := b.blockByIndex(ctx, chatID, topicID, blockIdx)
	if err != nil || !ok {
		b.answerCallback(ctx, query.ID, "Мгновенные уведомления выключены", false)
		return
	}
	text, kb := blockDetailView(blockIdx, updated)
	b.editMenu(ctx, chatID, messageID, text, kb)
	b.answerCallback(ctx, query.ID, "Мгновенные уведомления выключены", false)
}

func (b *Bot) setBlockDigestOffByIndex(ctx context.Context, query telego.CallbackQuery, chatID int64, topicID, messageID, blockIdx int) {
	blk, ok, err := b.blockByIndex(ctx, chatID, topicID, blockIdx)
	if err != nil {
		b.logger.Error("loading block", "chat_id", chatID, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось изменить порог дайджеста.", true)
		return
	}
	if !ok {
		b.showBlocksMenu(ctx, query, chatID, topicID, messageID)
		return
	}

	if _, err := b.store.SetBlockDigestSeverity(ctx, chatID, topicID, blk.Name, false, models.SeverityAny); err != nil {
		b.logger.Error("disabling block digest severity", "chat_id", chatID, "block", blk.Name, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось изменить порог дайджеста.", true)
		return
	}

	updated, ok, err := b.blockByIndex(ctx, chatID, topicID, blockIdx)
	if err != nil || !ok {
		b.answerCallback(ctx, query.ID, "Дайджест выключен", false)
		return
	}
	text, kb := blockDetailView(blockIdx, updated)
	b.editMenu(ctx, chatID, messageID, text, kb)
	b.answerCallback(ctx, query.ID, "Дайджест выключен", false)
}

func (b *Bot) setBlockDigestSeverityByIndex(ctx context.Context, query telego.CallbackQuery, chatID int64, topicID, messageID, blockIdx, levelInt int) {
	blk, ok, err := b.blockByIndex(ctx, chatID, topicID, blockIdx)
	if err != nil {
		b.logger.Error("loading block", "chat_id", chatID, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось изменить порог дайджеста.", true)
		return
	}
	if !ok {
		b.showBlocksMenu(ctx, query, chatID, topicID, messageID)
		return
	}

	level := models.SeverityLevel(levelInt)
	if _, err := b.store.SetBlockDigestSeverity(ctx, chatID, topicID, blk.Name, true, level); err != nil {
		b.logger.Error("setting block digest severity", "chat_id", chatID, "block", blk.Name, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось изменить порог дайджеста.", true)
		return
	}

	updated, ok, err := b.blockByIndex(ctx, chatID, topicID, blockIdx)
	if err != nil || !ok {
		b.answerCallback(ctx, query.ID, "Дайджест: "+level.String(), false)
		return
	}
	text, kb := blockDetailView(blockIdx, updated)
	b.editMenu(ctx, chatID, messageID, text, kb)
	b.answerCallback(ctx, query.ID, "Дайджест: "+level.String(), false)
}

// --- /settings inline UI: per-block blacklist ---

// maxBlockBlacklistButtons caps how many delete buttons the block
// blacklist menu renders, matching maxBlacklistButtons.
const maxBlockBlacklistButtons = 30

// blockBlacklistMenuView renders a single block's own blacklist screen —
// mirrors blacklistMenuView, scoped to one block instead of the whole
// scope. idx is baked into every button's callback_data, same convention
// as blockDetailView.
func blockBlacklistMenuView(idx int, blk models.Block) (string, *telego.InlineKeyboardMarkup) {
	text := fmt.Sprintf("🚫 Чёрный список блока «%s» (нажмите, чтобы удалить) — уязвимости с этими словами/фразами не проходят через этот блок (но могут пройти через основной набор или другой блок):", html.EscapeString(blk.Name))
	if len(blk.Blacklist) == 0 {
		text = fmt.Sprintf("🚫 Чёрный список блока «%s» пуст.", html.EscapeString(blk.Name))
	}
	shown := blk.Blacklist
	if len(shown) > maxBlockBlacklistButtons {
		shown = shown[:maxBlockBlacklistButtons]
		text += fmt.Sprintf("\n\n(показаны первые %d из %d)", maxBlockBlacklistButtons, len(blk.Blacklist))
	}

	rows := make([][]telego.InlineKeyboardButton, 0, len(shown)+2)
	for i, term := range shown {
		rows = append(rows, tu.InlineKeyboardRow(
			tu.InlineKeyboardButton("❌ "+term).WithCallbackData(fmt.Sprintf("%s%d:%d", cbBlockBlDel, idx, i)),
		))
	}
	rows = append(rows,
		tu.InlineKeyboardRow(tu.InlineKeyboardButton("➕ Добавить").WithCallbackData(cbBlockBlAdd+strconv.Itoa(idx))),
		tu.InlineKeyboardRow(tu.InlineKeyboardButton("⬅ Назад").WithCallbackData(cbBlockView+strconv.Itoa(idx))),
	)
	return text, tu.InlineKeyboard(rows...)
}

func (b *Bot) showBlockBlacklistMenu(ctx context.Context, query telego.CallbackQuery, chatID int64, topicID, messageID, idx int) {
	blk, ok, err := b.blockByIndex(ctx, chatID, topicID, idx)
	if err != nil {
		b.logger.Error("loading block", "chat_id", chatID, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось загрузить блок.", true)
		return
	}
	if !ok {
		b.showBlocksMenu(ctx, query, chatID, topicID, messageID)
		return
	}
	text, kb := blockBlacklistMenuView(idx, blk)
	b.editMenu(ctx, chatID, messageID, text, kb)
	b.answerCallback(ctx, query.ID, "", false)
}

func (b *Bot) startBlockBlacklistAdd(ctx context.Context, query telego.CallbackQuery, chatID int64, topicID, messageID, idx int) {
	blk, ok, err := b.blockByIndex(ctx, chatID, topicID, idx)
	if err != nil {
		b.logger.Error("loading block", "chat_id", chatID, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось загрузить блок.", true)
		return
	}
	if !ok {
		b.showBlocksMenu(ctx, query, chatID, topicID, messageID)
		return
	}

	b.setPendingBlockBlacklistAdd(pendingKey{chatID: chatID, topicID: topicID, userID: query.From.ID}, idx)
	cancelKb := tu.InlineKeyboard(tu.InlineKeyboardRow(tu.InlineKeyboardButton("❌ Отмена").WithCallbackData(cbBlockBl + strconv.Itoa(idx))))
	b.editMenu(ctx, chatID, messageID,
		fmt.Sprintf("✍️ Отправьте одно или несколько слов/фраз для чёрного списка блока «%s» через пробел одним сообщением. Многословную фразу — в кавычках: \"proof of concept\".", html.EscapeString(blk.Name)),
		cancelKb)
	b.answerCallback(ctx, query.ID, "", false)
}

func (b *Bot) handlePendingBlockBlacklistAdd(ctx *th.Context, m telego.Message, key pendingKey, blockIndex int) {
	blk, ok, err := b.blockByIndex(ctx, key.chatID, key.topicID, blockIndex)
	if err != nil {
		b.logger.Error("loading block", "chat_id", key.chatID, "error", err)
		b.reply(ctx, m, "⚠️ Не удалось загрузить блок.")
		return
	}
	if !ok {
		b.reply(ctx, m, "Блок не найден (возможно, его удалили). Откройте /settings и попробуйте снова.")
		return
	}

	terms := textutil.NormalizeWords(textutil.SplitPhrases(m.Text))
	if len(terms) == 0 {
		b.reply(ctx, m, "Не нашёл ни одного слова. Откройте /settings и попробуйте снова.")
		return
	}

	var added []string
	for _, t := range terms {
		ok, err := b.store.AddBlockBlacklist(ctx, key.chatID, key.topicID, blk.Name, t)
		if err != nil {
			b.logger.Error("adding block blacklist term", "chat_id", key.chatID, "block", blk.Name, "term", t, "error", err)
			continue
		}
		if ok {
			added = append(added, t)
		}
	}
	if len(added) == 0 {
		b.reply(ctx, m, "⚠️ Не удалось добавить в чёрный список блока.")
		return
	}

	summary := fmt.Sprintf("✅ В чёрный список блока «%s» добавлены:\n%s", html.EscapeString(blk.Name), bulletList(added))
	updated, ok, err := b.blockByIndex(ctx, key.chatID, key.topicID, blockIndex)
	if err != nil || !ok {
		b.reply(ctx, m, summary)
		return
	}
	text, kb := blockBlacklistMenuView(blockIndex, updated)
	reply := tu.Message(tu.ID(key.chatID), summary+"\n\n"+text).WithParseMode(telego.ModeHTML).WithReplyMarkup(kb)
	if key.topicID != 0 {
		reply = reply.WithMessageThreadID(key.topicID)
	}
	if _, err := ctx.Bot().SendMessage(ctx, reply); err != nil {
		b.logger.Error("sending block blacklist menu", "chat_id", key.chatID, "error", err)
	}
}

func (b *Bot) deleteBlockBlacklistByIndex(ctx context.Context, query telego.CallbackQuery, chatID int64, topicID, messageID, blockIdx, termIdx int) {
	blk, ok, err := b.blockByIndex(ctx, chatID, topicID, blockIdx)
	if err != nil {
		b.logger.Error("loading block", "chat_id", chatID, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось удалить.", true)
		return
	}
	if !ok || termIdx < 0 || termIdx >= len(blk.Blacklist) {
		b.showBlocksMenu(ctx, query, chatID, topicID, messageID)
		return
	}

	removed := blk.Blacklist[termIdx]
	if _, err := b.store.RemoveBlockBlacklist(ctx, chatID, topicID, blk.Name, removed); err != nil {
		b.logger.Error("removing block blacklist term", "chat_id", chatID, "block", blk.Name, "error", err)
		b.answerCallback(ctx, query.ID, "⚠️ Не удалось удалить.", true)
		return
	}

	updated, ok, err := b.blockByIndex(ctx, chatID, topicID, blockIdx)
	if err != nil || !ok {
		b.answerCallback(ctx, query.ID, "Удалено: "+removed, false)
		return
	}
	text, kb := blockBlacklistMenuView(blockIdx, updated)
	b.editMenu(ctx, chatID, messageID, text, kb)
	b.answerCallback(ctx, query.ID, "Удалено: "+removed, false)
}

// parseIntSuffix parses a callback_data suffix that's a single index.
func parseIntSuffix(s string) (int, bool) {
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, false
	}
	return n, true
}

// parseIntPair splits "a:b" into two ints, for callback_data suffixes that
// address a nested item (a block, then something within it).
func parseIntPair(s string) (int, int, bool) {
	parts := strings.SplitN(s, ":", 2)
	if len(parts) != 2 {
		return 0, 0, false
	}
	a, err1 := strconv.Atoi(parts[0])
	b, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return a, b, true
}
