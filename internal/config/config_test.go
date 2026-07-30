package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadDefaults(t *testing.T) {
	t.Setenv("BOT_TOKEN", "123456:fake-token")

	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if cfg.Telegram.Token != "123456:fake-token" {
		t.Errorf("Telegram.Token = %q, want from BOT_TOKEN env var", cfg.Telegram.Token)
	}
	if cfg.Scanner.PollInterval != 15*time.Minute {
		t.Errorf("Scanner.PollInterval = %v, want default 15m", cfg.Scanner.PollInterval)
	}
	if cfg.Sources.NVD.ResultsPerPage != 200 {
		t.Errorf("Sources.NVD.ResultsPerPage = %d, want default 200", cfg.Sources.NVD.ResultsPerPage)
	}
	if !cfg.Admin.RequireGroupAdmin {
		t.Error("Admin.RequireGroupAdmin should default to true")
	}
}

func TestLoadMissingTokenFails(t *testing.T) {
	if _, err := Load(""); err == nil {
		t.Fatal("expected error when no token is configured")
	}
}

func TestLoadFromYAMLFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	yamlContent := `
telegram:
  token: "yaml-token"
scanner:
  poll_interval: 5m
sources:
  nvd:
    api_key: "yaml-api-key"
`
	if err := os.WriteFile(path, []byte(yamlContent), 0o600); err != nil {
		t.Fatalf("writing test config: %v", err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if cfg.Telegram.Token != "yaml-token" {
		t.Errorf("Telegram.Token = %q, want %q", cfg.Telegram.Token, "yaml-token")
	}
	if cfg.Scanner.PollInterval != 5*time.Minute {
		t.Errorf("Scanner.PollInterval = %v, want 5m", cfg.Scanner.PollInterval)
	}
	if cfg.Sources.NVD.APIKey != "yaml-api-key" {
		t.Errorf("Sources.NVD.APIKey = %q, want %q", cfg.Sources.NVD.APIKey, "yaml-api-key")
	}
	// Untouched defaults should survive unmarshalling on top of the YAML file.
	if cfg.Sources.FSTEC.RefreshInterval != 24*time.Hour {
		t.Errorf("Sources.FSTEC.RefreshInterval = %v, want default 24h", cfg.Sources.FSTEC.RefreshInterval)
	}
}

func TestEnvOverridesYAML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("telegram:\n  token: \"yaml-token\"\n"), 0o600); err != nil {
		t.Fatalf("writing test config: %v", err)
	}

	t.Setenv("BOT_TOKEN", "env-token")

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Telegram.Token != "env-token" {
		t.Errorf("Telegram.Token = %q, want env override %q", cfg.Telegram.Token, "env-token")
	}
}

func TestUnknownEnvVarsAreIgnored(t *testing.T) {
	t.Setenv("BOT_TOKEN", "123456:fake-token")
	t.Setenv("BOT_SOME_UNKNOWN_SETTING", "x")

	if _, err := Load(""); err != nil {
		t.Fatalf("Load() error = %v", err)
	}
}

func TestValidateRejectsBadResultsPerPage(t *testing.T) {
	cfg := defaults()
	cfg.Telegram.Token = "x"
	cfg.Sources.NVD.ResultsPerPage = 5000

	if err := cfg.validate(); err == nil {
		t.Fatal("expected validation error for results_per_page > 2000")
	}
}

// TestLoadExampleConfig guards against the shipped example config file
// drifting out of sync with the actual Config struct (a typo'd or stale
// key would otherwise go unnoticed since unknown YAML keys aren't an
// error, but wrong *types* or an outright syntax error would be, and are
// worth catching in CI rather than by an operator at deploy time).
func TestLoadExampleConfig(t *testing.T) {
	t.Setenv("BOT_TOKEN", "123456:fake-token-for-example-config-validation")

	cfg, err := Load("../../config/config.example.yaml")
	if err != nil {
		t.Fatalf("Load(config.example.yaml) error = %v", err)
	}

	if cfg.Sources.KEV.RefreshInterval != 6*time.Hour {
		t.Errorf("Sources.KEV.RefreshInterval = %v, want 6h", cfg.Sources.KEV.RefreshInterval)
	}
	if cfg.Sources.GHSA.RefreshInterval != 30*time.Minute {
		t.Errorf("Sources.GHSA.RefreshInterval = %v, want 30m", cfg.Sources.GHSA.RefreshInterval)
	}
	if cfg.Storage.Retention != 180*24*time.Hour {
		t.Errorf("Storage.Retention = %v, want 180 days", cfg.Storage.Retention)
	}
	if cfg.Storage.HousekeepingInterval != 24*time.Hour {
		t.Errorf("Storage.HousekeepingInterval = %v, want 24h", cfg.Storage.HousekeepingInterval)
	}
}
