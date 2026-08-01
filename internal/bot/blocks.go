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
)

const (
	cbSeverity    = "s:sev"
	cbSeveritySet = "s:sev:set:" // + level int

	cbBlocks      = "s:blk"
	cbBlockNew    = "s:blk:new"
	cbBlockView   = "s:blk:v:"      // + block index
	cbBlockDel    = "s:blk:del:"    // + block index
	cbBlockKwAdd  = "s:blk:kw:add:" // + block index
	cbBlockKwDel  = "s:blk:kw:del:" // + "blockIndex:kwIndex"
	cbBlockSevSet = "s:blk:sev:"    // + "blockIndex:level"
)

// severityLevels is every selectable threshold, in ascending order, for
// rendering as a row of preset buttons.
var severityLevels = []models.SeverityLevel{
	models.SeverityAny, models.SeverityLow, models.SeverityMedium, models.SeverityHigh, models.SeverityCritical,
}

func (b *Bot) handleSeverity(ctx *th.Context, m telego.Message) error {
	chatID, topicID := m.Chat.ID, topicIDOf(m)
	level, err := b.store.GetScopeSeverity(ctx, chatID, topicID)
	if err != nil {
		b.logger.Error("reading scope severity", "chat_id", chatID, "error", err)
		b.reply(ctx, m, "⚠️ Не удалось получить порог серьёзности.")
		return nil
	}
	b.reply(ctx, m, fmt.Sprintf("Текущий порог серьёзности для основного набора ключевых слов: <b>%s</b>.\n\nИзменить — через /settings.", html.EscapeString(level.String())))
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
		fmt.Fprintf(&sb, "\n🔹 <b>%s</b> — порог: %s\n", html.EscapeString(blk.Name), html.EscapeString(blk.MinSeverity.String()))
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

func severityButtonLabel(lvl, current models.SeverityLevel) string {
	mark := "⬜"
	if lvl == current {
		mark = "✅"
	}
	return mark + " " + lvl.String()
}

func (b *Bot) severityMenuView(ctx context.Context, chatID int64, topicID int) (string, *telego.InlineKeyboardMarkup, error) {
	level, err := b.store.GetScopeSeverity(ctx, chatID, topicID)
	if err != nil {
		return "", nil, err
	}
	text := fmt.Sprintf(
		"⚠️ Порог серьёзности для основного набора ключевых слов: <b>%s</b>.\n\n"+
			"Уязвимости ниже порога не уведомляются, но остаются доступны через /lookback.",
		html.EscapeString(level.String()))

	rows := make([][]telego.InlineKeyboardButton, 0, len(severityLevels)+1)
	for _, lvl := range severityLevels {
		rows = append(rows, tu.InlineKeyboardRow(
			tu.InlineKeyboardButton(severityButtonLabel(lvl, level)).WithCallbackData(cbSeveritySet+strconv.Itoa(int(lvl))),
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
	if err := b.refreshSeverityMenu(ctx, chatID, topicID, messageID); err != nil {
		b.logger.Error("building severity menu", "chat_id", chatID, "error", err)
	}
	b.answerCallback(ctx, query.ID, "Порог: "+level.String(), false)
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
	fmt.Fprintf(&sb, "🔹 <b>%s</b>\nПорог: %s\n", html.EscapeString(blk.Name), html.EscapeString(blk.MinSeverity.String()))
	if len(blk.Keywords) == 0 {
		sb.WriteString("\nКлючевых слов нет.")
	} else {
		sb.WriteString("\nКлючевые слова (нажмите, чтобы удалить):")
	}

	rows := make([][]telego.InlineKeyboardButton, 0, len(blk.Keywords)+3) // + add-keyword row, severity row, back/delete rows
	for j, kw := range blk.Keywords {
		rows = append(rows, tu.InlineKeyboardRow(
			tu.InlineKeyboardButton("❌ "+kw).WithCallbackData(fmt.Sprintf("%s%d:%d", cbBlockKwDel, idx, j)),
		))
	}
	rows = append(rows, tu.InlineKeyboardRow(tu.InlineKeyboardButton("➕ Добавить слово/фразу").WithCallbackData(cbBlockKwAdd+strconv.Itoa(idx))))

	sevRow := make([]telego.InlineKeyboardButton, 0, len(severityLevels))
	for _, lvl := range severityLevels {
		sevRow = append(sevRow, tu.InlineKeyboardButton(severityButtonLabel(lvl, blk.MinSeverity)).
			WithCallbackData(fmt.Sprintf("%s%d:%d", cbBlockSevSet, idx, int(lvl))))
	}
	rows = append(rows, sevRow)

	rows = append(rows,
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

	words := normalizeWords(splitPhrases(m.Text))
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

	updated, ok, err := b.blockByIndex(ctx, chatID, topicID, blockIdx)
	if err != nil || !ok {
		b.answerCallback(ctx, query.ID, "Порог: "+level.String(), false)
		return
	}
	text, kb := blockDetailView(blockIdx, updated)
	b.editMenu(ctx, chatID, messageID, text, kb)
	b.answerCallback(ctx, query.ID, "Порог: "+level.String(), false)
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
