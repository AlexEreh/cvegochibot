// Command bot runs the vulnerability-tracking Telegram bot.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/alexereshkin/cvegochibot/internal/bot"
	"github.com/alexereshkin/cvegochibot/internal/config"
	"github.com/alexereshkin/cvegochibot/internal/llm"
	"github.com/alexereshkin/cvegochibot/internal/scanner"
	"github.com/alexereshkin/cvegochibot/internal/sources"
	"github.com/alexereshkin/cvegochibot/internal/sources/fstec"
	"github.com/alexereshkin/cvegochibot/internal/sources/ghsa"
	"github.com/alexereshkin/cvegochibot/internal/sources/kev"
	"github.com/alexereshkin/cvegochibot/internal/sources/nvd"
	"github.com/alexereshkin/cvegochibot/internal/storage"
	"github.com/alexereshkin/cvegochibot/internal/threatmodel"
)

const shutdownTimeout = 15 * time.Second

func main() {
	if err := run(); err != nil {
		slog.Error("fatal error", "error", err)
		os.Exit(1)
	}
}

func run() error {
	configPath := flag.String("config", "config/config.yaml", "path to the YAML configuration file")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}

	logger := newLogger(cfg.Log.Level)
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Resolved (not the raw, possibly-relative cfg.Storage.Path) so the
	// startup log line unambiguously says which file is actually in use.
	// A relative storage.path (the default, "./data/bot.db") resolves
	// against the process's working directory — running the bot manually
	// from a shell and via systemd (which sets an absolute
	// BOT_STORAGE_PATH; see deploy/systemd/cvegochibot.service) with a
	// relative path configured would silently open two different,
	// unrelated database files, which looks exactly like the chat's
	// keywords "reset" even though nothing was ever deleted.
	storagePath, err := filepath.Abs(cfg.Storage.Path)
	if err != nil {
		return fmt.Errorf("resolving storage path %s: %w", cfg.Storage.Path, err)
	}

	store, err := storage.Open(ctx, storagePath)
	if err != nil {
		return fmt.Errorf("opening storage: %w", err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			logger.Error("closing storage", "error", err)
		}
	}()

	registry, err := buildRegistry(cfg)
	if err != nil {
		return err
	}

	tgBot, err := bot.New(ctx, bot.Options{
		Token:             cfg.Telegram.Token,
		Debug:             cfg.Telegram.Debug,
		RequireGroupAdmin: cfg.Admin.RequireGroupAdmin,
		ThreatModel:       buildThreatModelGenerator(cfg, logger),
	}, store, registry, logger)
	if err != nil {
		return fmt.Errorf("starting bot: %w", err)
	}

	if err := tgBot.SetCommands(ctx); err != nil {
		logger.Warn("setting bot command menu", "error", err)
	}

	intervals := map[string]time.Duration{
		"nvd":   cfg.Scanner.PollInterval,
		"fstec": cfg.Sources.FSTEC.RefreshInterval,
		"kev":   cfg.Sources.KEV.RefreshInterval,
		"ghsa":  cfg.Sources.GHSA.RefreshInterval,
	}
	sc := scanner.New(store, registry, tgBot, cfg.Scanner.PollInterval, intervals, logger)

	scannerDone := make(chan struct{})
	go func() {
		defer close(scannerDone)
		sc.Run(ctx)
	}()

	housekeepingDone := make(chan struct{})
	go func() {
		defer close(housekeepingDone)
		runHousekeeping(ctx, store, cfg.Storage.Retention, cfg.Storage.HousekeepingInterval, logger)
	}()

	digestDone := make(chan struct{})
	go func() {
		defer close(digestDone)
		sc.RunDigest(ctx, cfg.Digest.Interval)
	}()

	botDone := make(chan error, 1)
	go func() {
		botDone <- tgBot.Start()
	}()

	logger.Info("bot started", "storage", storagePath, "sources", registry.Names())

	select {
	case err := <-botDone:
		stop()
		<-scannerDone
		<-housekeepingDone
		<-digestDone
		return err
	case <-ctx.Done():
		logger.Info("shutdown signal received")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := tgBot.Stop(shutdownCtx); err != nil {
		logger.Warn("stopping bot handler", "error", err)
	}
	<-botDone
	<-scannerDone
	<-housekeepingDone
	<-digestDone

	return nil
}

func buildRegistry(cfg *config.Config) (*sources.Registry, error) {
	nvdProvider := nvd.New(
		cfg.Sources.NVD.BaseURL,
		cfg.Sources.NVD.APIKey,
		cfg.Sources.NVD.ResultsPerPage,
		cfg.Scanner.HTTPTimeout,
	)

	fstecProvider, err := fstec.New(
		cfg.Sources.FSTEC.ExportURL,
		cfg.Sources.FSTEC.DownloadTimeout,
		cfg.Sources.FSTEC.ExtraCACertPath,
		cfg.Sources.FSTEC.FetchTrustedCA,
	)
	if err != nil {
		return nil, fmt.Errorf("configuring fstec source: %w", err)
	}

	kevProvider := kev.New(cfg.Sources.KEV.FeedURL, cfg.Sources.KEV.HTTPTimeout)
	ghsaProvider := ghsa.New(cfg.Sources.GHSA.BaseURL, cfg.Sources.GHSA.Token, cfg.Sources.GHSA.HTTPTimeout)

	return sources.NewRegistry(nvdProvider, fstecProvider, kevProvider, ghsaProvider), nil
}

// buildThreatModelGenerator wires up /threatmodel's LLM client (and, if
// configured, Langfuse tracing of its calls). The returned Generator is
// safe to pass through unconditionally — threatmodel.Generator.Configured
// reports false and Generate returns ErrNotConfigured when
// cfg.ThreatModel.LLM wasn't fully set, so the command replies explaining
// how to enable it instead of the feature silently not existing.
func buildThreatModelGenerator(cfg *config.Config, logger *slog.Logger) *threatmodel.Generator {
	tracer := llm.NewLangFuseTracer(
		cfg.ThreatModel.LangFuse.Host,
		cfg.ThreatModel.LangFuse.PublicKey,
		cfg.ThreatModel.LangFuse.SecretKey,
		logger,
	)
	client := llm.New(
		cfg.ThreatModel.LLM.BaseURL,
		cfg.ThreatModel.LLM.APIKey,
		cfg.ThreatModel.LLM.Model,
		cfg.ThreatModel.LLM.HTTPTimeout,
		tracer,
	)
	return threatmodel.New(client)
}

// runHousekeeping periodically prunes bookkeeping rows older than
// retention (seen_vulnerabilities, vulnerability_sources — see
// storage.Store.Prune) and reclaims the freed disk space (VACUUM), so the
// database doesn't grow without bound over the bot's lifetime. It runs an
// initial prune immediately, then on every interval tick, until ctx is
// cancelled. A non-positive interval disables housekeeping entirely.
func runHousekeeping(ctx context.Context, store *storage.Store, retention, interval time.Duration, logger *slog.Logger) {
	if interval <= 0 {
		logger.Info("database housekeeping disabled (housekeeping_interval <= 0)")
		return
	}

	run := func() {
		cutoff := time.Now().Add(-retention)
		seenRemoved, sourcesRemoved, digestRemoved, err := store.Prune(ctx, cutoff)
		if err != nil {
			logger.Error("pruning old database records", "error", err)
			return
		}
		if seenRemoved == 0 && sourcesRemoved == 0 && digestRemoved == 0 {
			return
		}
		logger.Info("pruned old database records", "seen_removed", seenRemoved, "sources_removed", sourcesRemoved, "digest_removed", digestRemoved, "cutoff", cutoff)
		if err := store.Vacuum(ctx); err != nil {
			logger.Error("vacuuming database", "error", err)
		}
	}

	run()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			run()
		}
	}
}

func newLogger(level string) *slog.Logger {
	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(level)); err != nil {
		lvl = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: lvl}))
}
