// Package bot wires up the Telegram bot: command handlers that manage
// per-chat, per-topic keyword and source subscriptions, and delivery of
// scanner notifications.
package bot

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/mymmrac/telego"
	th "github.com/mymmrac/telego/telegohandler"
	tu "github.com/mymmrac/telego/telegoutil"

	"github.com/alexereshkin/cvegochibot/internal/models"
	"github.com/alexereshkin/cvegochibot/internal/sources"
	"github.com/alexereshkin/cvegochibot/internal/threatmodel"
)

// Store is the persistence interface the bot depends on.
type Store interface {
	AddKeyword(ctx context.Context, chatID int64, topicID int, keyword string) error
	RemoveKeyword(ctx context.Context, chatID int64, topicID int, keyword string) (bool, error)
	ListKeywords(ctx context.Context, chatID int64, topicID int) ([]string, error)
	AddSource(ctx context.Context, chatID int64, topicID int, source string) error
	RemoveSource(ctx context.Context, chatID int64, topicID int, source string) (bool, error)
	ListSources(ctx context.Context, chatID int64, topicID int) ([]string, error)
	// SearchVulnerabilities backs /lookback: chatID/topicID are used to
	// mark each result with whether this scope was already notified about
	// it (LookbackResult.Notified) and whether it's currently blacklisted
	// (LookbackResult.Blacklisted) — both alongside the group-key/keyword
	// text search itself.
	SearchVulnerabilities(ctx context.Context, chatID int64, topicID int, keywords []string) ([]models.LookbackResult, error)
	// AddBlacklist, RemoveBlacklist, and ListBlacklist manage terms that
	// suppress a notification entirely for a scope — see
	// models.Scope.Blacklist / Scope.Matches.
	AddBlacklist(ctx context.Context, chatID int64, topicID int, phrase string) error
	RemoveBlacklist(ctx context.Context, chatID int64, topicID int, phrase string) (bool, error)
	ListBlacklist(ctx context.Context, chatID int64, topicID int) ([]string, error)
	// ProviderLastRun reports when source last completed a poll cycle
	// (successful or not — see internal/scanner.Scanner.pollProvider,
	// which only advances this after a Fetch succeeds), so commands can
	// show *why* a source has contributed nothing yet: never polled, or
	// polled but found no matches. Without this, a source silently and
	// permanently failing (e.g. FSTEC's TLS root CA requirement, see
	// README) looks identical to "hasn't had a chance to run yet".
	ProviderLastRun(ctx context.Context, source string) (time.Time, bool, error)
	// GetThreatProfile, SetThreatProfile, and DeleteThreatProfile persist
	// the free-text description /threatmodel analyzes, so a chat/topic
	// doesn't need to re-enter it on every regeneration.
	GetThreatProfile(ctx context.Context, chatID int64, topicID int) (string, bool, error)
	SetThreatProfile(ctx context.Context, chatID int64, topicID int, description string) error
	DeleteThreatProfile(ctx context.Context, chatID int64, topicID int) (bool, error)
	// GetScopeSeverity/SetScopeSeverity threshold the scope's default
	// (unblocked) keyword set — see models.Vulnerability.Tier.
	GetScopeSeverity(ctx context.Context, chatID int64, topicID int) (models.SeverityLevel, error)
	SetScopeSeverity(ctx context.Context, chatID int64, topicID int, level models.SeverityLevel) error
	// GetScopeInstantDisabled/SetScopeInstantDisabled are the default set's
	// instant on/off switch — see models.Vulnerability.Tier. disabled=false
	// (instant on) is its zero-value/never-configured state.
	GetScopeInstantDisabled(ctx context.Context, chatID int64, topicID int) (bool, error)
	SetScopeInstantDisabled(ctx context.Context, chatID int64, topicID int, disabled bool) error
	// GetScopeDigestSeverity/SetScopeDigestSeverity are the default set's
	// digest threshold — see models.Vulnerability.Tier. enabled=false means
	// digest is off for the default set (its zero-value/never-configured
	// state); level is only meaningful when enabled is true.
	GetScopeDigestSeverity(ctx context.Context, chatID int64, topicID int) (enabled bool, level models.SeverityLevel, err error)
	SetScopeDigestSeverity(ctx context.Context, chatID int64, topicID int, enabled bool, level models.SeverityLevel) error
	// AddBlock, DeleteBlock, SetBlockSeverity, SetBlockInstantDisabled,
	// SetBlockDigestSeverity, AddBlockKeyword, RemoveBlockKeyword,
	// AddBlockBlacklist, RemoveBlockBlacklist, and ListBlocks manage
	// models.Block — named, independently-thresholded keyword groups
	// layered on top of a scope's default keyword set.
	AddBlock(ctx context.Context, chatID int64, topicID int, name string) error
	DeleteBlock(ctx context.Context, chatID int64, topicID int, name string) (bool, error)
	SetBlockSeverity(ctx context.Context, chatID int64, topicID int, name string, level models.SeverityLevel) (bool, error)
	SetBlockInstantDisabled(ctx context.Context, chatID int64, topicID int, name string, disabled bool) (bool, error)
	SetBlockDigestSeverity(ctx context.Context, chatID int64, topicID int, name string, enabled bool, level models.SeverityLevel) (bool, error)
	AddBlockKeyword(ctx context.Context, chatID int64, topicID int, name, keyword string) (bool, error)
	RemoveBlockKeyword(ctx context.Context, chatID int64, topicID int, name, keyword string) (bool, error)
	AddBlockBlacklist(ctx context.Context, chatID int64, topicID int, name, phrase string) (bool, error)
	RemoveBlockBlacklist(ctx context.Context, chatID int64, topicID int, name, phrase string) (bool, error)
	ListBlocks(ctx context.Context, chatID int64, topicID int) ([]models.Block, error)
	// ClearScope wipes every keyword/source/block/blacklist/severity
	// setting for a scope — used by /import to reset before applying an
	// imported configuration (see models.ScopeExport).
	ClearScope(ctx context.Context, chatID int64, topicID int) error
}

// Bot wires together the Telegram connection, command handlers, and the
// storage/source registry backing them.
type Bot struct {
	tg                *telego.Bot
	handler           *th.BotHandler
	store             Store
	registry          *sources.Registry
	requireGroupAdmin bool
	logger            *slog.Logger

	// username is this bot's own @username, fetched once via GetMe. It's
	// used to tell "/cmd" and "/cmd@this_bot" apart from "/cmd@other_bot"
	// in groups where more than one bot is present — Telegram delivers
	// every command-shaped message to every bot in the chat regardless of
	// which one it's addressed to, so without this check a command
	// explicitly sent to a different bot would still be executed here.
	username string

	// threatModel generates /threatmodel analyses. Nil when the feature
	// isn't configured (see threatmodel.Generator.Configured) — handlers
	// must check before use and reply that it's unavailable rather than
	// panicking on a nil dereference.
	threatModel *threatmodel.Generator

	pendingMu sync.Mutex
	pending   map[pendingKey]pendingState

	// tmKeywords caches each scope's most recently generated /threatmodel
	// keyword suggestions, so the "add as keywords" button doesn't need to
	// round-trip the whole list through Telegram's ~64-byte callback_data.
	tmKeywordsMu sync.Mutex
	tmKeywords   map[scopeKey]tmKeywordsEntry
}

// Options configures a new Bot.
type Options struct {
	Token             string
	Debug             bool
	RequireGroupAdmin bool
	// ThreatModel, when non-nil and configured (see
	// threatmodel.Generator.Configured), enables /threatmodel. Nil or
	// unconfigured disables it; the command replies explaining how to set
	// it up rather than being hidden, so an operator who hasn't configured
	// it yet still discovers it exists.
	ThreatModel *threatmodel.Generator
}

// New creates the Telegram bot, opens a long-polling update stream, and
// registers all command handlers. It does not start processing updates;
// call Start for that.
func New(ctx context.Context, opts Options, store Store, registry *sources.Registry, logger *slog.Logger) (*Bot, error) {
	if logger == nil {
		logger = slog.Default()
	}

	tg, err := telego.NewBot(opts.Token, telego.WithDefaultLogger(opts.Debug, true))
	if err != nil {
		return nil, fmt.Errorf("bot: creating telego bot: %w", err)
	}

	me, err := tg.GetMe(ctx)
	if err != nil {
		return nil, fmt.Errorf("bot: calling getMe (checking token): %w", err)
	}

	updates, err := tg.UpdatesViaLongPolling(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("bot: starting long polling: %w", err)
	}

	handler, err := th.NewBotHandler(tg, updates)
	if err != nil {
		return nil, fmt.Errorf("bot: creating handler: %w", err)
	}

	b := &Bot{
		tg:                tg,
		handler:           handler,
		store:             store,
		registry:          registry,
		requireGroupAdmin: opts.RequireGroupAdmin,
		logger:            logger,
		username:          me.Username,
		threatModel:       opts.ThreatModel,
		pending:           make(map[pendingKey]pendingState),
		tmKeywords:        make(map[scopeKey]tmKeywordsEntry),
	}
	b.registerHandlers()

	return b, nil
}

// Start blocks, processing updates until Stop is called or the context
// passed to New is cancelled.
func (b *Bot) Start() error {
	return b.handler.Start()
}

// Stop stops processing updates, waiting for in-flight handlers to finish
// or ctx to expire, whichever comes first.
func (b *Bot) Stop(ctx context.Context) error {
	return b.handler.StopWithContext(ctx)
}

// SetCommands registers the bot's command list with Telegram so clients show
// them in the "/" command menu.
func (b *Bot) SetCommands(ctx context.Context) error {
	cmds := make([]telego.BotCommand, 0, len(commandDescriptions))
	for _, c := range commandDescriptions {
		cmds = append(cmds, telego.BotCommand{Command: c.name, Description: c.description})
	}
	return b.tg.SetMyCommands(ctx, &telego.SetMyCommandsParams{Commands: cmds})
}

// Notify implements scanner.Notifier: it delivers a matched vulnerability to
// the given chat, and to the given forum topic within it when topicID != 0.
// related lists every other source (if any) known to also report the same
// underlying vulnerability, rendered as "also see" cross-reference links.
// platform must be models.PlatformTelegram — Bot is a Telegram-only
// Notifier; a future multi-platform router (see internal/scanner.Notifier's
// doc comment) is what's responsible for never routing another platform's
// scope here, and this check is what catches it loudly if it ever does,
// rather than silently calling Telegram's API with a chatID that was never
// a real Telegram chat.
func (b *Bot) Notify(ctx context.Context, platform string, chatID int64, topicID int, match models.MatchResult, v models.Vulnerability, related []models.Ref) error {
	if platform != models.PlatformTelegram {
		return fmt.Errorf("bot: Notify called for platform %q, want %q", platform, models.PlatformTelegram)
	}
	msg := tu.Message(tu.ID(chatID), formatVulnerability(match, v, related)).
		WithParseMode(telego.ModeHTML).
		WithLinkPreviewOptions(&telego.LinkPreviewOptions{IsDisabled: true})
	if topicID != 0 {
		msg = msg.WithMessageThreadID(topicID)
	}
	_, err := b.tg.SendMessage(ctx, msg)
	return err
}

// NotifyDigest implements scanner.Notifier's digest half: it delivers a
// batch of vulnerabilities accumulated for a scope's digest (see
// Scanner.RunDigest) as one or more messages — chunked (see formatDigest)
// since a broad digest keyword/block could accumulate more entries than a
// single Telegram message allows. platform must be models.PlatformTelegram —
// see Notify's doc comment.
func (b *Bot) NotifyDigest(ctx context.Context, platform string, chatID int64, topicID int, entries []models.DigestEntry) error {
	if platform != models.PlatformTelegram {
		return fmt.Errorf("bot: NotifyDigest called for platform %q, want %q", platform, models.PlatformTelegram)
	}
	chunks := chunkDigestEntries(entries)
	for i, chunk := range chunks {
		msg := tu.Message(tu.ID(chatID), formatDigest(chunk, i+1, len(chunks), len(entries))).
			WithParseMode(telego.ModeHTML).
			WithLinkPreviewOptions(&telego.LinkPreviewOptions{IsDisabled: true})
		if topicID != 0 {
			msg = msg.WithMessageThreadID(topicID)
		}
		if _, err := b.tg.SendMessage(ctx, msg); err != nil {
			return fmt.Errorf("bot: sending digest chunk %d/%d: %w", i+1, len(chunks), err)
		}
	}
	return nil
}
