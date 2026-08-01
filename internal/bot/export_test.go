package bot

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/alexereshkin/cvegochibot/internal/models"
)

func TestExportFilenameIncludesTopicWhenPresent(t *testing.T) {
	if got := exportFilename(123, 0); got != "cvegochibot-settings-123.json" {
		t.Errorf("exportFilename(123, 0) = %q, want no topic suffix", got)
	}
	if got := exportFilename(123, 42); got != "cvegochibot-settings-123-42.json" {
		t.Errorf("exportFilename(123, 42) = %q, want a topic suffix", got)
	}
}

func TestBuildScopeExportGathersFullConfiguration(t *testing.T) {
	b, store := testBot(t)
	ctx := context.Background()
	_ = store.AddKeyword(ctx, 1, 0, "nginx")
	_ = store.AddSource(ctx, 1, 0, "nvd")
	_ = store.SetScopeSeverity(ctx, 1, 0, models.SeverityHigh)
	_ = store.SetScopeInstantDisabled(ctx, 1, 0, true)
	_ = store.SetScopeDigestSeverity(ctx, 1, 0, true, models.SeverityLow)
	_ = store.AddBlock(ctx, 1, 0, "critical-only")
	_, _ = store.AddBlockKeyword(ctx, 1, 0, "critical-only", "postgresql")
	_, _ = store.SetBlockSeverity(ctx, 1, 0, "critical-only", models.SeverityCritical)
	_, _ = store.AddBlockBlacklist(ctx, 1, 0, "critical-only", "block phrase")
	_ = store.AddBlacklist(ctx, 1, 0, "test build")

	exp, err := b.buildScopeExport(ctx, 1, 0)
	if err != nil {
		t.Fatalf("buildScopeExport() error = %v", err)
	}

	if exp.Version != models.ScopeExportVersion {
		t.Errorf("Version = %d, want %d", exp.Version, models.ScopeExportVersion)
	}
	if exp.ExportedAt == "" {
		t.Error("ExportedAt should be populated")
	}
	if len(exp.Keywords) != 1 || exp.Keywords[0] != "nginx" {
		t.Errorf("Keywords = %v, want [nginx]", exp.Keywords)
	}
	if len(exp.Sources) != 1 || exp.Sources[0] != "nvd" {
		t.Errorf("Sources = %v, want [nvd]", exp.Sources)
	}
	if exp.MinSeverity != models.SeverityHigh {
		t.Errorf("MinSeverity = %v, want SeverityHigh", exp.MinSeverity)
	}
	if !exp.InstantDisabled {
		t.Error("InstantDisabled = false, want true")
	}
	if !exp.DigestEnabled || exp.DigestMinSeverity != models.SeverityLow {
		t.Errorf("digest = (%v, %v), want (true, SeverityLow)", exp.DigestEnabled, exp.DigestMinSeverity)
	}
	if len(exp.Blocks) != 1 || exp.Blocks[0].Name != "critical-only" || exp.Blocks[0].MinSeverity != models.SeverityCritical {
		t.Errorf("Blocks = %+v, unexpected", exp.Blocks)
	}
	if len(exp.Blocks[0].Blacklist) != 1 || exp.Blocks[0].Blacklist[0] != "block phrase" {
		t.Errorf("Blocks[0].Blacklist = %v, want [block phrase]", exp.Blocks[0].Blacklist)
	}
	if len(exp.Blacklist) != 1 || exp.Blacklist[0] != "test build" {
		t.Errorf("Blacklist = %v, want [test build]", exp.Blacklist)
	}
}

func TestApplyScopeExportReplacesExistingConfig(t *testing.T) {
	b, store := testBot(t)
	ctx := context.Background()

	// Pre-existing config, entirely different from what's about to be
	// imported — must not survive the import.
	_ = store.AddKeyword(ctx, 1, 0, "apache")
	_ = store.AddSource(ctx, 1, 0, "fstec")
	_ = store.SetScopeSeverity(ctx, 1, 0, models.SeverityLow)
	_ = store.AddBlacklist(ctx, 1, 0, "stale term")

	exp := &models.ScopeExport{
		Version:           models.ScopeExportVersion,
		Keywords:          []string{"nginx", "iptables"},
		Sources:           []string{"nvd"},
		MinSeverity:       models.SeverityHigh,
		InstantDisabled:   true,
		DigestEnabled:     true,
		DigestMinSeverity: models.SeverityLow,
		Blocks: []models.Block{
			{
				Name: "critical-only", Keywords: []string{"postgresql"}, MinSeverity: models.SeverityCritical,
				InstantDisabled: true, Blacklist: []string{"block phrase"},
			},
		},
		Blacklist: []string{"test build"},
	}

	summary, err := b.applyScopeExport(ctx, 1, 0, exp)
	if err != nil {
		t.Fatalf("applyScopeExport() error = %v", err)
	}
	if summary == "" {
		t.Error("expected a non-empty summary")
	}

	keywords, _ := store.ListKeywords(ctx, 1, 0)
	if len(keywords) != 2 || !contains(keywords, "nginx") || !contains(keywords, "iptables") {
		t.Errorf("keywords after import = %v, want [nginx iptables] and nothing from before", keywords)
	}
	if contains(keywords, "apache") {
		t.Error("stale pre-existing keyword \"apache\" survived the import")
	}

	sourcesList, _ := store.ListSources(ctx, 1, 0)
	if len(sourcesList) != 1 || sourcesList[0] != "nvd" {
		t.Errorf("sources after import = %v, want [nvd] (fstec from before must be gone)", sourcesList)
	}

	level, _ := store.GetScopeSeverity(ctx, 1, 0)
	if level != models.SeverityHigh {
		t.Errorf("severity after import = %v, want SeverityHigh", level)
	}
	instantDisabled, _ := store.GetScopeInstantDisabled(ctx, 1, 0)
	if !instantDisabled {
		t.Error("instant-disabled after import = false, want true")
	}

	blacklist, _ := store.ListBlacklist(ctx, 1, 0)
	if len(blacklist) != 1 || blacklist[0] != "test build" {
		t.Errorf("blacklist after import = %v, want [test build] (stale term gone)", blacklist)
	}

	blocks, _ := store.ListBlocks(ctx, 1, 0)
	if len(blocks) != 1 || blocks[0].Name != "critical-only" || len(blocks[0].Keywords) != 1 || blocks[0].Keywords[0] != "postgresql" {
		t.Errorf("blocks after import = %+v, unexpected", blocks)
	}
	if !blocks[0].InstantDisabled {
		t.Error("block InstantDisabled after import = false, want true")
	}
	if len(blocks[0].Blacklist) != 1 || blocks[0].Blacklist[0] != "block phrase" {
		t.Errorf("block Blacklist after import = %v, want [block phrase]", blocks[0].Blacklist)
	}
}

func TestApplyScopeExportSkipsUnknownSources(t *testing.T) {
	b, store := testBot(t)
	ctx := context.Background()

	exp := &models.ScopeExport{
		Version: models.ScopeExportVersion,
		Sources: []string{"nvd", "not-a-real-source"},
	}

	if _, err := b.applyScopeExport(ctx, 1, 0, exp); err != nil {
		t.Fatalf("applyScopeExport() error = %v", err)
	}

	sourcesList, _ := store.ListSources(ctx, 1, 0)
	if len(sourcesList) != 1 || sourcesList[0] != "nvd" {
		t.Errorf("sources after import = %v, want only the known one (nvd)", sourcesList)
	}
}

// TestSanitizeURLErrorStripsBotToken guards against a real leak: botAPI's
// file-download URL embeds the live bot token in its path
// (https://api.telegram.org/file/bot<TOKEN>/...), and *url.Error — which
// http.Client.Do returns on any transport failure (DNS, connection
// refused, timeout, etc.) — includes that full URL verbatim in its
// Error() string. If such an error is ever logged unsanitized, the token
// ends up in logs. sanitizeURLError must strip the URL before the error
// is wrapped for logging.
func TestSanitizeURLErrorStripsBotToken(t *testing.T) {
	const token = "123456:AAHiddenBotTokenShouldNotLeak"
	rawURL := "https://api.telegram.org/file/bot" + token + "/documents/file_1.json"
	urlErr := &url.Error{Op: "Get", URL: rawURL, Err: errors.New("connection refused")}

	// Sanity check: the raw error (what we must NOT log) does contain the
	// token, proving this test would catch a regression.
	if !strings.Contains(urlErr.Error(), token) {
		t.Fatalf("test setup invalid: raw *url.Error does not contain the token: %v", urlErr)
	}

	sanitized := sanitizeURLError(urlErr)
	if strings.Contains(sanitized.Error(), token) {
		t.Errorf("sanitizeURLError(%v) = %v, still contains the bot token", urlErr, sanitized)
	}
	if strings.Contains(sanitized.Error(), rawURL) {
		t.Errorf("sanitizeURLError(%v) = %v, still contains the request URL", urlErr, sanitized)
	}
	if !strings.Contains(sanitized.Error(), "connection refused") {
		t.Errorf("sanitizeURLError(%v) = %v, lost the underlying cause", urlErr, sanitized)
	}
}

func TestSanitizeURLErrorPassesThroughNonURLErrors(t *testing.T) {
	plain := errors.New("some other failure")
	if got := sanitizeURLError(plain); !errors.Is(got, plain) {
		t.Errorf("sanitizeURLError(%v) = %v, want the same error returned unchanged", plain, got)
	}
}

// TestApplyScopeExportSummaryReportsPartialFailures guards the fix for a
// real gap: previously, a per-item failure while re-creating the imported
// configuration was only logged, never surfaced to the user — the reply
// claimed success (or, for the blacklist specifically, reported the
// export's total count rather than how many actually got re-created) even
// when part of the import silently didn't apply. The summary must now
// report "N из M" per category and add a warning line whenever any
// category is short.
func TestApplyScopeExportSummaryReportsPartialFailures(t *testing.T) {
	b, _ := testBot(t)
	ctx := context.Background()

	exp := &models.ScopeExport{
		Version:   models.ScopeExportVersion,
		Keywords:  []string{"nginx"},
		Sources:   []string{"nvd", "not-a-real-source"},
		Blacklist: []string{"term-one", "term-two"},
	}

	summary, err := b.applyScopeExport(ctx, 1, 0, exp)
	if err != nil {
		t.Fatalf("applyScopeExport() error = %v", err)
	}

	if !strings.Contains(summary, "Ключевых слов: 1 из 1") {
		t.Errorf("summary = %q, want a full keywords count (no failures there)", summary)
	}
	if !strings.Contains(summary, "Источников: 1 из 2") {
		t.Errorf("summary = %q, want the unknown source to be reflected as a shortfall (1 из 2)", summary)
	}
	if !strings.Contains(summary, "Чёрный список: 2 из 2") {
		t.Errorf("summary = %q, want the actual re-created blacklist count, not just the export's total", summary)
	}
	if !strings.Contains(summary, "⚠️") {
		t.Errorf("summary = %q, want a warning line since the source import was only partial", summary)
	}
}

// TestApplyScopeExportSummarySeverityAndInstantAreIndependentCounters is
// the regression test for a real gap an adversarial review found: the
// severity level and the instant on/off switch are two independent store
// writes (SetScopeSeverity, SetScopeInstantDisabled), but used to share a
// single "Порог серьёзности: N из 1" counter — so if only one of the two
// writes failed, the summary couldn't say which, unlike every other
// category in this function (each of which maps to exactly one store
// call). They must now report as two separate lines.
func TestApplyScopeExportSummarySeverityAndInstantAreIndependentCounters(t *testing.T) {
	b, store := testBot(t)
	ctx := context.Background()
	store.setInstantErr = errors.New("db error")

	exp := &models.ScopeExport{Version: models.ScopeExportVersion, MinSeverity: models.SeverityHigh}
	summary, err := b.applyScopeExport(ctx, 1, 0, exp)
	if err != nil {
		t.Fatalf("applyScopeExport() error = %v", err)
	}

	if !strings.Contains(summary, "Порог серьёзности: 1 из 1") {
		t.Errorf("summary = %q, want the severity level reported as fully applied — only the instant-disabled write failed", summary)
	}
	if !strings.Contains(summary, "Мгновенные уведомления: 0 из 1") {
		t.Errorf("summary = %q, want the instant on/off switch reported as failed, independently of the severity level", summary)
	}
}

// TestApplyScopeExportSummaryReportsBlockBlacklist mirrors the existing
// "Ключевых слов в блоках" conditional summary line for block-scoped
// blacklist terms — only shown when at least one block actually has any.
func TestApplyScopeExportSummaryReportsBlockBlacklist(t *testing.T) {
	b, _ := testBot(t)
	ctx := context.Background()

	exp := &models.ScopeExport{
		Version: models.ScopeExportVersion,
		Blocks: []models.Block{
			{Name: "b1", Blacklist: []string{"apache", "test build"}},
		},
	}

	summary, err := b.applyScopeExport(ctx, 1, 0, exp)
	if err != nil {
		t.Fatalf("applyScopeExport() error = %v", err)
	}
	if !strings.Contains(summary, "Чёрный список в блоках: 2 из 2") {
		t.Errorf("summary = %q, want the block blacklist count reported", summary)
	}
}

// TestApplyScopeExportSummaryOmitsBlockBlacklistLineWhenNoneExist ensures
// the conditional line doesn't clutter a summary for exports with no
// block-scoped blacklist terms at all.
func TestApplyScopeExportSummaryOmitsBlockBlacklistLineWhenNoneExist(t *testing.T) {
	b, _ := testBot(t)
	ctx := context.Background()

	exp := &models.ScopeExport{
		Version: models.ScopeExportVersion,
		Blocks:  []models.Block{{Name: "b1"}},
	}

	summary, err := b.applyScopeExport(ctx, 1, 0, exp)
	if err != nil {
		t.Fatalf("applyScopeExport() error = %v", err)
	}
	if strings.Contains(summary, "Чёрный список в блоках") {
		t.Errorf("summary = %q, want no block-blacklist line when no block has any terms", summary)
	}
}

// TestApplyScopeExportSummaryNoWarningWhenEverythingApplies is the
// counterpart to the partial-failure test above: a clean import (nothing
// skipped or failed) must not scare the user with a warning line.
func TestApplyScopeExportSummaryNoWarningWhenEverythingApplies(t *testing.T) {
	b, _ := testBot(t)
	ctx := context.Background()

	exp := &models.ScopeExport{
		Version:  models.ScopeExportVersion,
		Keywords: []string{"nginx"},
		Sources:  []string{"nvd"},
	}

	summary, err := b.applyScopeExport(ctx, 1, 0, exp)
	if err != nil {
		t.Fatalf("applyScopeExport() error = %v", err)
	}
	if strings.Contains(summary, "⚠️") {
		t.Errorf("summary = %q, should not contain a warning when nothing failed", summary)
	}
}

func TestApplyScopeExportEmptyExportClearsScope(t *testing.T) {
	b, store := testBot(t)
	ctx := context.Background()
	_ = store.AddKeyword(ctx, 1, 0, "nginx")

	if _, err := b.applyScopeExport(ctx, 1, 0, &models.ScopeExport{Version: models.ScopeExportVersion}); err != nil {
		t.Fatalf("applyScopeExport() error = %v", err)
	}

	keywords, _ := store.ListKeywords(ctx, 1, 0)
	if len(keywords) != 0 {
		t.Errorf("keywords after importing an empty export = %v, want empty", keywords)
	}
}
