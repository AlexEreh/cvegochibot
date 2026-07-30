// Command bot runs the vulnerability-tracking Telegram bot.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/alexereshkin/cvegochibot/internal/bot"
	"github.com/alexereshkin/cvegochibot/internal/config"
	"github.com/alexereshkin/cvegochibot/internal/scanner"
	"github.com/alexereshkin/cvegochibot/internal/sources"
	"github.com/alexereshkin/cvegochibot/internal/sources/fstec"
	"github.com/alexereshkin/cvegochibot/internal/sources/ghsa"
	"github.com/alexereshkin/cvegochibot/internal/sources/kev"
	"github.com/alexereshkin/cvegochibot/internal/sources/nvd"
	"github.com/alexereshkin/cvegochibot/internal/storage"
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

	store, err := storage.Open(ctx, cfg.Storage.Path)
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

	botDone := make(chan error, 1)
	go func() {
		botDone <- tgBot.Start()
	}()

	logger.Info("bot started", "storage", cfg.Storage.Path, "sources", registry.Names())

	select {
	case err := <-botDone:
		stop()
		<-scannerDone
		<-housekeepingDone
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
	)
	if err != nil {
		return nil, fmt.Errorf("configuring fstec source: %w", err)
	}

	kevProvider := kev.New(cfg.Sources.KEV.FeedURL, cfg.Sources.KEV.HTTPTimeout)
	ghsaProvider := ghsa.New(cfg.Sources.GHSA.BaseURL, cfg.Sources.GHSA.Token, cfg.Sources.GHSA.HTTPTimeout)

	return sources.NewRegistry(nvdProvider, fstecProvider, kevProvider, ghsaProvider), nil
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
		seenRemoved, sourcesRemoved, err := store.Prune(ctx, cutoff)
		if err != nil {
			logger.Error("pruning old database records", "error", err)
			return
		}
		if seenRemoved == 0 && sourcesRemoved == 0 {
			return
		}
		logger.Info("pruned old database records", "seen_removed", seenRemoved, "sources_removed", sourcesRemoved, "cutoff", cutoff)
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
