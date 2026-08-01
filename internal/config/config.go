// Package config loads bot configuration from a YAML file and environment
// variables using koanf.
package config

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/knadh/koanf/parsers/yaml"
	env "github.com/knadh/koanf/providers/env/v2"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/v2"
)

// TelegramConfig holds Telegram Bot API connection settings.
type TelegramConfig struct {
	Token string `koanf:"token"`
	Debug bool   `koanf:"debug"`
}

// StorageConfig holds persistence settings.
type StorageConfig struct {
	Path string `koanf:"path"`
	// Retention bounds how long dedup/cross-reference bookkeeping
	// (seen_vulnerabilities, vulnerability_sources rows) is kept before
	// the periodic housekeeping job prunes it, to bound database growth
	// over time. 0 disables pruning entirely.
	Retention time.Duration `koanf:"retention"`
	// HousekeepingInterval is how often the prune-then-VACUUM cycle runs.
	// 0 disables housekeeping entirely (Retention is then ignored).
	HousekeepingInterval time.Duration `koanf:"housekeeping_interval"`
}

// ScannerConfig controls the background vulnerability polling loop.
type ScannerConfig struct {
	PollInterval time.Duration `koanf:"poll_interval"`
	HTTPTimeout  time.Duration `koanf:"http_timeout"`
}

// DigestConfig controls the periodic digest sender (see
// scanner.Scanner.RunDigest). It's a single, bot-wide schedule rather than
// per-scope: every chat/topic that has enabled a digest threshold (see
// README's "Дайджест" section) shares the same send interval, the same
// tradeoff scanner.poll_interval and storage.housekeeping_interval already
// make — one config knob instead of a per-scope cron scheduler.
type DigestConfig struct {
	// Interval is how often queued digest items are sent. 0 or negative
	// disables sending entirely — items still queue (matched vulnerabilities
	// below a scope's instant threshold but above its digest one) but are
	// never delivered, so leaving this unset after enabling a digest
	// threshold would silently accumulate an ever-growing, never-sent queue;
	// the default is a sensible always-on interval specifically so that
	// doesn't happen by omission.
	Interval time.Duration `koanf:"interval"`
}

// LLMConfig holds OpenAI-compatible chat completions settings for
// /threatmodel. BaseURL, APIKey, and Model must all be set for the feature
// to be enabled; it's off by default (empty APIKey) since it's an optional
// external dependency with a real per-call cost, not something every
// deployment needs.
type LLMConfig struct {
	// BaseURL is the API root, e.g. "https://api.openai.com/v1" or any
	// self-hosted/proxy endpoint implementing the same REST shape (vLLM,
	// Ollama, LiteLLM, ...).
	BaseURL     string        `koanf:"base_url"`
	APIKey      string        `koanf:"api_key"`
	Model       string        `koanf:"model"`
	HTTPTimeout time.Duration `koanf:"http_timeout"`
}

// LangFuseConfig holds optional Langfuse tracing settings for LLM calls.
// Purely observability — tracing failures never affect /threatmodel's
// actual result (see llm.LangFuseTracer). Disabled unless Host, PublicKey,
// and SecretKey are all set.
type LangFuseConfig struct {
	Host      string `koanf:"host"`
	PublicKey string `koanf:"public_key"`
	SecretKey string `koanf:"secret_key"`
}

// ThreatModelConfig holds settings for the /threatmodel command.
type ThreatModelConfig struct {
	LLM      LLMConfig      `koanf:"llm"`
	LangFuse LangFuseConfig `koanf:"langfuse"`
}

// NVDConfig holds NVD CVE API 2.0 connection settings.
type NVDConfig struct {
	BaseURL        string `koanf:"base_url"`
	APIKey         string `koanf:"api_key"`
	ResultsPerPage int    `koanf:"results_per_page"`
}

// FSTECConfig holds FSTEC BDU export settings.
type FSTECConfig struct {
	ExportURL       string        `koanf:"export_url"`
	RefreshInterval time.Duration `koanf:"refresh_interval"`
	DownloadTimeout time.Duration `koanf:"download_timeout"`
	// ExtraCACertPath optionally points to a PEM file containing the CA
	// certificate bdu.fstec.ru's TLS chain relies on (a Russian national
	// root CA that most default trust stores do not carry). When empty,
	// only the system trust store is used and requests may fail TLS
	// verification. See README for how to obtain the certificate.
	ExtraCACertPath string `koanf:"extra_ca_cert_path"`
	// FetchTrustedCA, when true, downloads and pins (by fingerprint) the
	// official Russian Trusted Root CA at runtime, then discovers and
	// verifies the intermediate currently signing the export host's TLS
	// chain — an alternative to ExtraCACertPath that doesn't require the
	// operator to manually obtain and place a certificate file. See
	// README's "БДУ ФСТЭК и TLS" section for the security rationale.
	FetchTrustedCA bool `koanf:"fetch_trusted_ca"`
}

// KEVConfig holds CISA Known Exploited Vulnerabilities catalog settings.
type KEVConfig struct {
	FeedURL         string        `koanf:"feed_url"`
	RefreshInterval time.Duration `koanf:"refresh_interval"`
	HTTPTimeout     time.Duration `koanf:"http_timeout"`
}

// GHSAConfig holds GitHub Security Advisories settings.
type GHSAConfig struct {
	BaseURL string `koanf:"base_url"`
	// Token is an optional GitHub personal access token. Without one,
	// GHSA polling is limited to 60 requests/hour instead of 5000/hour —
	// fine for a long refresh_interval, tight for a short one.
	Token           string        `koanf:"token"`
	RefreshInterval time.Duration `koanf:"refresh_interval"`
	HTTPTimeout     time.Duration `koanf:"http_timeout"`
}

// SourcesConfig holds settings for every registered vulnerability data source.
type SourcesConfig struct {
	NVD   NVDConfig   `koanf:"nvd"`
	FSTEC FSTECConfig `koanf:"fstec"`
	KEV   KEVConfig   `koanf:"kev"`
	GHSA  GHSAConfig  `koanf:"ghsa"`
}

// LogConfig controls application logging.
type LogConfig struct {
	Level string `koanf:"level"`
}

// AdminConfig controls access rules for chat-scoped configuration commands.
type AdminConfig struct {
	// RequireGroupAdmin, when true, restricts commands that mutate a chat's
	// keyword/source configuration to Telegram chat administrators in
	// groups, supergroups and channels. Private chats are never restricted.
	RequireGroupAdmin bool `koanf:"require_group_admin"`
}

// Config is the root application configuration.
type Config struct {
	Telegram    TelegramConfig    `koanf:"telegram"`
	Storage     StorageConfig     `koanf:"storage"`
	Scanner     ScannerConfig     `koanf:"scanner"`
	Digest      DigestConfig      `koanf:"digest"`
	Sources     SourcesConfig     `koanf:"sources"`
	Log         LogConfig         `koanf:"log"`
	Admin       AdminConfig       `koanf:"admin"`
	ThreatModel ThreatModelConfig `koanf:"threatmodel"`
}

// EnvPrefix is the prefix recognized on environment variables that override
// configuration file values.
const EnvPrefix = "BOT_"

// envKeyMap explicitly whitelists supported environment variable names
// (without EnvPrefix) and maps each to its dotted koanf config path. An
// explicit map is used instead of a generic "_" -> "." transform because
// several config keys (e.g. api_key, poll_interval) contain underscores of
// their own, which a generic transform cannot distinguish from nesting
// separators.
//
// #nosec G101 -- these are env *variable names* (e.g. "GHSA_TOKEN"), not
// credential values; no secret is hardcoded here.
var envKeyMap = map[string]string{
	"TOKEN":                         "telegram.token",
	"TELEGRAM_TOKEN":                "telegram.token",
	"TELEGRAM_DEBUG":                "telegram.debug",
	"STORAGE_PATH":                  "storage.path",
	"STORAGE_RETENTION":             "storage.retention",
	"STORAGE_HOUSEKEEPING_INTERVAL": "storage.housekeeping_interval",
	"SCANNER_POLL_INTERVAL":         "scanner.poll_interval",
	"SCANNER_HTTP_TIMEOUT":          "scanner.http_timeout",
	"DIGEST_INTERVAL":               "digest.interval",
	"NVD_BASE_URL":                  "sources.nvd.base_url",
	"NVD_API_KEY":                   "sources.nvd.api_key",
	"NVD_RESULTS_PER_PAGE":          "sources.nvd.results_per_page",
	"FSTEC_EXPORT_URL":              "sources.fstec.export_url",
	"FSTEC_REFRESH_INTERVAL":        "sources.fstec.refresh_interval",
	"FSTEC_DOWNLOAD_TIMEOUT":        "sources.fstec.download_timeout",
	"FSTEC_EXTRA_CA_CERT_PATH":      "sources.fstec.extra_ca_cert_path",
	"FSTEC_FETCH_TRUSTED_CA":        "sources.fstec.fetch_trusted_ca",
	"KEV_FEED_URL":                  "sources.kev.feed_url",
	"KEV_REFRESH_INTERVAL":          "sources.kev.refresh_interval",
	"KEV_HTTP_TIMEOUT":              "sources.kev.http_timeout",
	"GHSA_BASE_URL":                 "sources.ghsa.base_url",
	"GHSA_TOKEN":                    "sources.ghsa.token",
	"GHSA_REFRESH_INTERVAL":         "sources.ghsa.refresh_interval",
	"GHSA_HTTP_TIMEOUT":             "sources.ghsa.http_timeout",
	"LOG_LEVEL":                     "log.level",
	"ADMIN_REQUIRE_GROUP_ADMIN":     "admin.require_group_admin",
	"LLM_BASE_URL":                  "threatmodel.llm.base_url",
	"LLM_API_KEY":                   "threatmodel.llm.api_key",
	"LLM_MODEL":                     "threatmodel.llm.model",
	"LLM_HTTP_TIMEOUT":              "threatmodel.llm.http_timeout",
	"LANGFUSE_HOST":                 "threatmodel.langfuse.host",
	"LANGFUSE_PUBLIC_KEY":           "threatmodel.langfuse.public_key",
	"LANGFUSE_SECRET_KEY":           "threatmodel.langfuse.secret_key",
}

func defaults() Config {
	return Config{
		Storage: StorageConfig{
			Path:                 "./data/bot.db",
			Retention:            180 * 24 * time.Hour,
			HousekeepingInterval: 24 * time.Hour,
		},
		Scanner: ScannerConfig{
			PollInterval: 15 * time.Minute,
			HTTPTimeout:  20 * time.Second,
		},
		Digest: DigestConfig{
			Interval: 24 * time.Hour,
		},
		Sources: SourcesConfig{
			NVD: NVDConfig{
				BaseURL:        "https://services.nvd.nist.gov/rest/json/cves/2.0",
				ResultsPerPage: 200,
			},
			FSTEC: FSTECConfig{
				ExportURL:       "https://bdu.fstec.ru/files/documents/vulxml.zip",
				RefreshInterval: 24 * time.Hour,
				DownloadTimeout: 5 * time.Minute,
			},
			KEV: KEVConfig{
				FeedURL:         "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
				RefreshInterval: 6 * time.Hour,
				HTTPTimeout:     30 * time.Second,
			},
			GHSA: GHSAConfig{
				BaseURL:         "https://api.github.com/advisories",
				RefreshInterval: 30 * time.Minute,
				HTTPTimeout:     20 * time.Second,
			},
		},
		Log: LogConfig{
			Level: "info",
		},
		Admin: AdminConfig{
			RequireGroupAdmin: true,
		},
		ThreatModel: ThreatModelConfig{
			LLM: LLMConfig{
				// BaseURL/APIKey/Model deliberately left empty: /threatmodel
				// is opt-in (see README) and llm.Client.Configured reports
				// false until an operator sets all three.
				HTTPTimeout: 60 * time.Second,
			},
		},
	}
}

// Load reads configuration from the YAML file at path (if it exists) and
// then applies overrides from BOT_-prefixed environment variables. path may
// be empty, in which case only defaults and environment variables apply.
func Load(path string) (*Config, error) {
	cfg := defaults()

	k := koanf.New(".")

	if path != "" {
		if _, err := os.Stat(path); err == nil {
			if loadErr := k.Load(file.Provider(path), yaml.Parser()); loadErr != nil {
				return nil, fmt.Errorf("config: reading %s: %w", path, loadErr)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("config: checking %s: %w", path, err)
		}
	}

	envProvider := env.Provider(".", env.Opt{
		Prefix: EnvPrefix,
		TransformFunc: func(k, v string) (string, any) {
			name := strings.TrimPrefix(k, EnvPrefix)
			mapped, ok := envKeyMap[name]
			if !ok {
				return "", nil
			}
			return mapped, v
		},
	})
	if err := k.Load(envProvider, nil); err != nil {
		return nil, fmt.Errorf("config: reading environment: %w", err)
	}

	if err := k.Unmarshal("", &cfg); err != nil {
		return nil, fmt.Errorf("config: unmarshalling: %w", err)
	}

	if err := cfg.validate(); err != nil {
		return nil, err
	}

	return &cfg, nil
}

func (c *Config) validate() error {
	if c.Telegram.Token == "" {
		return errors.New("config: telegram.token is required (set it in the config file or via BOT_TOKEN)")
	}
	if c.Storage.Path == "" {
		return errors.New("config: storage.path must not be empty")
	}
	if c.Scanner.PollInterval <= 0 {
		return errors.New("config: scanner.poll_interval must be positive")
	}
	if c.Scanner.HTTPTimeout <= 0 {
		return errors.New("config: scanner.http_timeout must be positive")
	}
	if c.Sources.NVD.ResultsPerPage <= 0 || c.Sources.NVD.ResultsPerPage > 2000 {
		return errors.New("config: sources.nvd.results_per_page must be between 1 and 2000")
	}
	return nil
}
