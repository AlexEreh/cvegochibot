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
)

// Store is the persistence interface the bot depends on.
type Store interface {
	AddKeyword(ctx context.Context, chatID int64, topicID int, keyword string) error
	RemoveKeyword(ctx context.Context, chatID int64, topicID int, keyword string) (bool, error)
	ListKeywords(ctx context.Context, chatID int64, topicID int) ([]string, error)
	AddSource(ctx context.Context, chatID int64, topicID int, source string) error
	RemoveSource(ctx context.Context, chatID int64, topicID int, source string) (bool, error)
	ListSources(ctx context.Context, chatID int64, topicID int) ([]string, error)
	SearchVulnerabilities(ctx context.Context, keywords []string) ([]models.LookbackResult, error)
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

	pendingMu sync.Mutex
	pending   map[pendingKey]time.Time
}

// Options configures a new Bot.
type Options struct {
	Token             string
	Debug             bool
	RequireGroupAdmin bool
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
		pending:           make(map[pendingKey]time.Time),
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
func (b *Bot) Notify(ctx context.Context, chatID int64, topicID int, keyword string, v models.Vulnerability, related []models.Ref) error {
	msg := tu.Message(tu.ID(chatID), formatVulnerability(keyword, v, related)).
		WithParseMode(telego.ModeHTML).
		WithLinkPreviewOptions(&telego.LinkPreviewOptions{IsDisabled: true})
	if topicID != 0 {
		msg = msg.WithMessageThreadID(topicID)
	}
	_, err := b.tg.SendMessage(ctx, msg)
	return err
}
