// /export, /import: back up a chat/topic's full matching configuration
// (keywords, sources, severity/digest thresholds, blocks, blacklist) to a
// JSON file and restore it later — into the same scope, a different one, or
// even a different bot instance. Unlike every other mutating action in this
// package, these are dedicated text commands rather than /settings buttons:
// a whole-scope backup/restore is a fundamentally different kind of
// operation from day-to-day tweaking, and a Telegram document upload
// doesn't fit the inline-button model anyway (see registerHandlers).
package bot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/mymmrac/telego"
	th "github.com/mymmrac/telego/telegohandler"
	tu "github.com/mymmrac/telego/telegoutil"

	"github.com/alexereshkin/cvegochibot/internal/models"
)

// maxImportFileBytes caps how large an uploaded settings file may be — a
// generous, defensive limit: a real /export payload is at most a few KB
// even with hundreds of keywords and blocks, so anything near this size is
// not a genuine export and not worth spending bandwidth/memory reading in
// full. Enforced twice: against Telegram's own reported Document.FileSize
// up front (cheap, avoids even starting the download) and against the
// actual bytes read (in case FileSize is absent or understated), mirroring
// the io.LimitReader pattern internal/llm/client.go uses for LLM responses.
// This bounds download size only, not the number of store operations
// applyScopeExport ends up performing — a maximally packed 256 KB file
// could still list many thousands of short keywords/terms. That's an
// accepted tradeoff: /import is admin-only (see handleImportSettings),
// so the actor able to trigger it already has broad control over the
// scope's configuration through other commands anyway.
const maxImportFileBytes = 256 << 10 // 256 KB

// importDownloadTimeout bounds the outbound request fetching the uploaded
// file's bytes from Telegram's file storage, so a slow/unresponsive
// download can't hang the handler indefinitely.
const importDownloadTimeout = 15 * time.Second

func (b *Bot) handleExportSettings(ctx *th.Context, m telego.Message) error {
	chatID, topicID := m.Chat.ID, topicIDOf(m)

	exp, err := b.buildScopeExport(ctx, chatID, topicID)
	if err != nil {
		b.logger.Error("building settings export", "chat_id", chatID, "error", err)
		b.reply(ctx, m, "⚠️ Не удалось выгрузить настройки.")
		return nil
	}

	data, err := json.MarshalIndent(exp, "", "  ")
	if err != nil {
		b.logger.Error("encoding settings export", "chat_id", chatID, "error", err)
		b.reply(ctx, m, "⚠️ Не удалось выгрузить настройки.")
		return nil
	}

	doc := tu.Document(tu.ID(chatID), tu.FileFromBytes(data, exportFilename(chatID, topicID))).
		WithCaption("📤 Настройки этого чата" + topicSuffix(topicID) + ". Загрузить обратно (в этот или другой чат/тему) — /import.")
	if topicID != 0 {
		doc = doc.WithMessageThreadID(topicID)
	}
	if _, err := ctx.Bot().SendDocument(ctx, doc); err != nil {
		b.logger.Error("sending settings export", "chat_id", chatID, "error", err)
		b.reply(ctx, m, "⚠️ Не удалось отправить файл с настройками.")
	}
	return nil
}

func exportFilename(chatID int64, topicID int) string {
	name := fmt.Sprintf("cvegochibot-settings-%d", chatID)
	if topicID != 0 {
		name += fmt.Sprintf("-%d", topicID)
	}
	return name + ".json"
}

// buildScopeExport gathers chatID/topicID's full configuration into a
// models.ScopeExport, ready to marshal.
func (b *Bot) buildScopeExport(ctx context.Context, chatID int64, topicID int) (*models.ScopeExport, error) {
	keywords, err := b.store.ListKeywords(ctx, chatID, topicID)
	if err != nil {
		return nil, err
	}
	sourceNames, err := b.store.ListSources(ctx, chatID, topicID)
	if err != nil {
		return nil, err
	}
	minSeverity, err := b.store.GetScopeSeverity(ctx, chatID, topicID)
	if err != nil {
		return nil, err
	}
	instantDisabled, err := b.store.GetScopeInstantDisabled(ctx, chatID, topicID)
	if err != nil {
		return nil, err
	}
	digestEnabled, digestLevel, err := b.store.GetScopeDigestSeverity(ctx, chatID, topicID)
	if err != nil {
		return nil, err
	}
	blocks, err := b.store.ListBlocks(ctx, chatID, topicID)
	if err != nil {
		return nil, err
	}
	blacklist, err := b.store.ListBlacklist(ctx, chatID, topicID)
	if err != nil {
		return nil, err
	}

	return &models.ScopeExport{
		Version:           models.ScopeExportVersion,
		ExportedAt:        time.Now().UTC().Format(time.RFC3339),
		Keywords:          keywords,
		Sources:           sourceNames,
		MinSeverity:       minSeverity,
		InstantDisabled:   instantDisabled,
		DigestEnabled:     digestEnabled,
		DigestMinSeverity: digestLevel,
		Blocks:            blocks,
		Blacklist:         blacklist,
	}, nil
}

func (b *Bot) handleImportSettings(ctx *th.Context, m telego.Message) error {
	if !b.guardAdmin(ctx, m) {
		return nil
	}
	userID := userIDOf(m)
	if userID == 0 {
		b.reply(ctx, m, "⚠️ Не удалось определить пользователя.")
		return nil
	}

	chatID, topicID := m.Chat.ID, topicIDOf(m)
	b.setPending(pendingKey{chatID: chatID, topicID: topicID, userID: userID}, pendingImportSettings)
	b.reply(ctx, m,
		"⚠️ Импорт заменит текущие ключевые слова, источники, порог серьёзности (включая дайджест), блоки и чёрный список "+
			"этого чата"+topicSuffix(topicID)+" содержимым файла — прежние настройки будут удалены.\n\n"+
			"Отправьте JSON-файл, полученный через /export, одним сообщением.")
	return nil
}

// handlePendingImportSettings consumes the document a user sent in response
// to handleImportSettings' prompt: downloads it, validates it's a
// recognized /export payload, and replaces the scope's configuration with
// it (see applyScopeExport). Any failure along the way leaves the scope's
// existing configuration untouched — nothing is cleared until the uploaded
// file has been fully downloaded and successfully parsed.
func (b *Bot) handlePendingImportSettings(ctx *th.Context, m telego.Message, key pendingKey) {
	if m.Document == nil {
		b.reply(ctx, m, "Не нашёл файл. Отправьте JSON-файл с настройками, полученный через /export. Попробуйте снова: /import")
		return
	}
	if m.Document.FileSize > maxImportFileBytes {
		b.reply(ctx, m, fmt.Sprintf("⚠️ Файл слишком большой (%d байт, максимум %d) — это не похоже на файл, полученный через /export.", m.Document.FileSize, maxImportFileBytes))
		return
	}

	data, err := downloadTelegramFile(ctx, ctx.Bot(), m.Document.FileID)
	if err != nil {
		b.logger.Error("downloading import file", "chat_id", key.chatID, "error", err)
		b.reply(ctx, m, "⚠️ Не удалось скачать файл.")
		return
	}

	var exp models.ScopeExport
	if err := json.Unmarshal(data, &exp); err != nil {
		b.reply(ctx, m, "⚠️ Не удалось разобрать файл — это не похоже на настройки, экспортированные через /export.")
		return
	}
	if exp.Version != models.ScopeExportVersion {
		b.reply(ctx, m, fmt.Sprintf("⚠️ Неподдерживаемая версия формата настроек (%d, ожидается %d).", exp.Version, models.ScopeExportVersion))
		return
	}

	summary, err := b.applyScopeExport(ctx, key.chatID, key.topicID, &exp)
	if err != nil {
		b.logger.Error("applying settings import", "chat_id", key.chatID, "error", err)
		b.reply(ctx, m, "⚠️ Не удалось применить настройки.")
		return
	}
	b.reply(ctx, m, "✅ Настройки импортированы (прежние — заменены).\n\n"+summary)
}

// applyScopeExport replaces chatID/topicID's entire configuration with exp:
// clears the scope first (storage.Store.ClearScope, in one transaction),
// then re-creates everything from exp. A per-item failure while re-creating
// is logged and skipped rather than aborting the whole import — an
// unrecognized source name (e.g. from an export made against a different
// bot deployment with different registered sources) shouldn't block
// applying the rest of a perfectly good file. The returned summary reports
// "N из M" for every category (rather than just how many succeeded) so a
// partial failure is visible to the user in the reply itself, not only in
// the logs; if anything failed, a warning line is appended.
func (b *Bot) applyScopeExport(ctx context.Context, chatID int64, topicID int, exp *models.ScopeExport) (string, error) {
	if err := b.store.ClearScope(ctx, chatID, topicID); err != nil {
		return "", fmt.Errorf("clearing existing configuration: %w", err)
	}

	var anyFailed bool

	var addedKeywords, totalKeywords int
	for _, kw := range exp.Keywords {
		if kw == "" {
			continue
		}
		totalKeywords++
		if err := b.store.AddKeyword(ctx, chatID, topicID, kw); err != nil {
			b.logger.Error("importing keyword", "chat_id", chatID, "keyword", kw, "error", err)
			anyFailed = true
			continue
		}
		addedKeywords++
	}

	var addedSources, totalSources int
	for _, src := range exp.Sources {
		totalSources++
		if _, ok := b.registry.Get(src); !ok {
			b.logger.Warn("skipping unknown source in settings import", "chat_id", chatID, "source", src)
			anyFailed = true
			continue
		}
		if err := b.store.AddSource(ctx, chatID, topicID, src); err != nil {
			b.logger.Error("importing source", "chat_id", chatID, "source", src, "error", err)
			anyFailed = true
			continue
		}
		addedSources++
	}

	severityApplied := 1
	if err := b.store.SetScopeSeverity(ctx, chatID, topicID, exp.MinSeverity); err != nil {
		b.logger.Error("importing scope severity", "chat_id", chatID, "error", err)
		severityApplied = 0
		anyFailed = true
	}
	instantApplied := 1
	if err := b.store.SetScopeInstantDisabled(ctx, chatID, topicID, exp.InstantDisabled); err != nil {
		b.logger.Error("importing scope instant-disabled", "chat_id", chatID, "error", err)
		instantApplied = 0
		anyFailed = true
	}
	digestApplied := 1
	if err := b.store.SetScopeDigestSeverity(ctx, chatID, topicID, exp.DigestEnabled, exp.DigestMinSeverity); err != nil {
		b.logger.Error("importing scope digest severity", "chat_id", chatID, "error", err)
		digestApplied = 0
		anyFailed = true
	}

	var addedBlacklist, totalBlacklist int
	for _, term := range exp.Blacklist {
		if term == "" {
			continue
		}
		totalBlacklist++
		if err := b.store.AddBlacklist(ctx, chatID, topicID, term); err != nil {
			b.logger.Error("importing blacklist term", "chat_id", chatID, "term", term, "error", err)
			anyFailed = true
			continue
		}
		addedBlacklist++
	}

	var addedBlocks, totalBlocks, addedBlockKeywords, totalBlockKeywords, addedBlockBlacklist, totalBlockBlacklist int
	for _, blk := range exp.Blocks {
		if blk.Name == "" {
			continue
		}
		totalBlocks++
		if err := b.store.AddBlock(ctx, chatID, topicID, blk.Name); err != nil && !errors.Is(err, models.ErrBlockExists) {
			b.logger.Error("importing block", "chat_id", chatID, "block", blk.Name, "error", err)
			anyFailed = true
			continue
		}
		if _, err := b.store.SetBlockSeverity(ctx, chatID, topicID, blk.Name, blk.MinSeverity); err != nil {
			b.logger.Error("importing block severity", "chat_id", chatID, "block", blk.Name, "error", err)
			anyFailed = true
		}
		if _, err := b.store.SetBlockInstantDisabled(ctx, chatID, topicID, blk.Name, blk.InstantDisabled); err != nil {
			b.logger.Error("importing block instant-disabled", "chat_id", chatID, "block", blk.Name, "error", err)
			anyFailed = true
		}
		if _, err := b.store.SetBlockDigestSeverity(ctx, chatID, topicID, blk.Name, blk.DigestEnabled, blk.DigestMinSeverity); err != nil {
			b.logger.Error("importing block digest severity", "chat_id", chatID, "block", blk.Name, "error", err)
			anyFailed = true
		}
		for _, kw := range blk.Keywords {
			if kw == "" {
				continue
			}
			totalBlockKeywords++
			if _, err := b.store.AddBlockKeyword(ctx, chatID, topicID, blk.Name, kw); err != nil {
				b.logger.Error("importing block keyword", "chat_id", chatID, "block", blk.Name, "keyword", kw, "error", err)
				anyFailed = true
				continue
			}
			addedBlockKeywords++
		}
		for _, term := range blk.Blacklist {
			if term == "" {
				continue
			}
			totalBlockBlacklist++
			if _, err := b.store.AddBlockBlacklist(ctx, chatID, topicID, blk.Name, term); err != nil {
				b.logger.Error("importing block blacklist term", "chat_id", chatID, "block", blk.Name, "term", term, "error", err)
				anyFailed = true
				continue
			}
			addedBlockBlacklist++
		}
		addedBlocks++
	}

	summary := fmt.Sprintf(
		"Ключевых слов: %d из %d\nИсточников: %d из %d\nПорог серьёзности: %d из 1\nМгновенные уведомления: %d из 1\nПорог дайджеста: %d из 1\nБлоков: %d из %d",
		addedKeywords, totalKeywords, addedSources, totalSources, severityApplied, instantApplied, digestApplied, addedBlocks, totalBlocks)
	if totalBlockKeywords > 0 {
		summary += fmt.Sprintf("\nКлючевых слов в блоках: %d из %d", addedBlockKeywords, totalBlockKeywords)
	}
	if totalBlockBlacklist > 0 {
		summary += fmt.Sprintf("\nЧёрный список в блоках: %d из %d", addedBlockBlacklist, totalBlockBlacklist)
	}
	summary += fmt.Sprintf("\nЧёрный список: %d из %d", addedBlacklist, totalBlacklist)
	if anyFailed {
		summary += "\n\n⚠️ Часть настроек не удалось применить — подробности в логах."
	}

	return summary, nil
}

// downloadTelegramFile fetches fileID's bytes via the Bot API's
// getFile/file-download flow. Uses net/http directly (with an explicit
// timeout and a hard read cap) rather than telegoutil.DownloadFile, which
// has neither — consistent with how every other outbound HTTP call in this
// codebase (NVD/GHSA/FSTEC/KEV providers, the LLM client) is made through a
// bounded net/http.Client instead of an unbounded third-party helper.
func downloadTelegramFile(ctx context.Context, botAPI *telego.Bot, fileID string) ([]byte, error) {
	file, err := botAPI.GetFile(ctx, &telego.GetFileParams{FileID: fileID})
	if err != nil {
		return nil, fmt.Errorf("bot: getting file info: %w", err)
	}

	dlCtx, cancel := context.WithTimeout(ctx, importDownloadTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(dlCtx, http.MethodGet, botAPI.FileDownloadURL(file.FilePath), nil)
	if err != nil {
		return nil, fmt.Errorf("bot: building file download request: %w", sanitizeURLError(err))
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("bot: downloading file: %w", sanitizeURLError(err))
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("bot: downloading file: unexpected status %d", resp.StatusCode)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxImportFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("bot: reading downloaded file: %w", err)
	}
	if int64(len(data)) > maxImportFileBytes {
		return nil, fmt.Errorf("bot: downloaded file exceeds %d bytes", maxImportFileBytes)
	}
	return data, nil
}

// sanitizeURLError strips the request URL out of transport-level failures
// before they're wrapped and (eventually) logged. botAPI.FileDownloadURL
// embeds the live bot token in its path, and *url.Error — returned by both
// http.NewRequestWithContext on a malformed URL and http.Client.Do on any
// transport failure — includes the full request URL verbatim in its
// Error() string. Logging such an error as-is would leak the bot token.
// errors.As unwraps down to the underlying cause (e.g. a DNS or
// connection-refused error), which is all that's operationally useful
// anyway; anything that isn't a *url.Error is returned unchanged.
func sanitizeURLError(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return fmt.Errorf("%s: %w", urlErr.Op, urlErr.Err)
	}
	return err
}
