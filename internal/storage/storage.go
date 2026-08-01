// Package storage implements SQLite-backed persistence for per-chat,
// per-topic keyword and source subscriptions, deduplication state, and
// provider polling cursors.
package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"modernc.org/sqlite" // registers the "sqlite" database/sql driver; also used directly for sqlite.Error

	"github.com/alexereshkin/cvegochibot/internal/models"
)

// sqliteConstraintUnique is SQLite's SQLITE_CONSTRAINT_UNIQUE result code
// (a UNIQUE index or PRIMARY KEY violation) — see
// https://www.sqlite.org/rescode.html#constraint_unique.
const sqliteConstraintUnique = 2067

// isUniqueConstraintErr reports whether err is a SQLite unique-constraint
// violation, so callers can turn it into a specific sentinel error (e.g.
// ErrBlockExists) instead of a generic wrapped failure.
func isUniqueConstraintErr(err error) bool {
	var sqliteErr *sqlite.Error
	return errors.As(err, &sqliteErr) && sqliteErr.Code() == sqliteConstraintUnique
}

const schema = `
CREATE TABLE IF NOT EXISTS keywords (
	chat_id    INTEGER NOT NULL,
	topic_id   INTEGER NOT NULL DEFAULT 0,
	keyword    TEXT NOT NULL COLLATE NOCASE,
	created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
	PRIMARY KEY (chat_id, topic_id, keyword)
);

-- blacklist holds terms that suppress a notification entirely for a
-- chat/topic: if a vulnerability's match text contains any blacklisted
-- term, it is not reported regardless of which keyword or block would
-- otherwise have matched it — see models.Scope.Matches.
CREATE TABLE IF NOT EXISTS blacklist (
	chat_id    INTEGER NOT NULL,
	topic_id   INTEGER NOT NULL DEFAULT 0,
	phrase     TEXT NOT NULL COLLATE NOCASE,
	created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
	PRIMARY KEY (chat_id, topic_id, phrase)
);

-- scope_settings holds per-(chat,topic) settings that aren't naturally a
-- row-per-item table like keywords/chat_sources. Currently just
-- min_severity, the threshold applied to the scope's default (unblocked)
-- keyword set — see models.Vulnerability.MeetsThreshold. A scope with no
-- row here has the zero value (models.SeverityAny — no threshold).
CREATE TABLE IF NOT EXISTS scope_settings (
	chat_id      INTEGER NOT NULL,
	topic_id     INTEGER NOT NULL DEFAULT 0,
	min_severity INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (chat_id, topic_id)
);

-- blocks are named, independently-thresholded keyword/phrase groups within
-- a chat/topic — see models.Block. Keywords belonging to a block live in
-- block_keywords, not the main keywords table, which continues to hold
-- only the scope's default (unblocked, scope_settings-thresholded) set.
CREATE TABLE IF NOT EXISTS blocks (
	id           INTEGER PRIMARY KEY AUTOINCREMENT,
	chat_id      INTEGER NOT NULL,
	topic_id     INTEGER NOT NULL DEFAULT 0,
	name         TEXT NOT NULL COLLATE NOCASE,
	min_severity INTEGER NOT NULL DEFAULT 0,
	created_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
	UNIQUE (chat_id, topic_id, name)
);

CREATE TABLE IF NOT EXISTS block_keywords (
	block_id INTEGER NOT NULL REFERENCES blocks(id) ON DELETE CASCADE,
	keyword  TEXT NOT NULL COLLATE NOCASE,
	PRIMARY KEY (block_id, keyword)
);

CREATE TABLE IF NOT EXISTS chat_sources (
	chat_id    INTEGER NOT NULL,
	topic_id   INTEGER NOT NULL DEFAULT 0,
	source     TEXT NOT NULL,
	-- enabled_at gates notifications: a vulnerability last changed before
	-- this timestamp is treated as pre-existing rather than newly
	-- surfaced, so enabling a source doesn't replay its entire history.
	enabled_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
	created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
	PRIMARY KEY (chat_id, topic_id, source)
);

CREATE TABLE IF NOT EXISTS seen_vulnerabilities (
	chat_id  INTEGER NOT NULL,
	topic_id INTEGER NOT NULL DEFAULT 0,
	vuln_id  TEXT NOT NULL,
	seen_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
	PRIMARY KEY (chat_id, topic_id, vuln_id)
);
CREATE INDEX IF NOT EXISTS idx_seen_vulnerabilities_seen_at ON seen_vulnerabilities(seen_at);

CREATE TABLE IF NOT EXISTS provider_state (
	source     TEXT PRIMARY KEY,
	state      BLOB,
	updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- vulnerability_sources cross-references a vulnerability (grouped by
-- models.Vulnerability.GroupKey, usually a CVE ID) across every source that
-- has reported it, so a notification can list "also see: <other sources>"
-- and so the scanner can recognize the same vulnerability arriving from a
-- second source as already handled instead of sending a duplicate alert.
CREATE TABLE IF NOT EXISTS vulnerability_sources (
	group_key  TEXT NOT NULL,
	source     TEXT NOT NULL,
	vuln_id    TEXT NOT NULL,
	title      TEXT NOT NULL,
	url        TEXT NOT NULL,
	-- match_text is the same text models.Vulnerability.MatchText() used
	-- for live keyword matching (ID + title + description + products),
	-- kept so /lookback can search history with identical semantics
	-- instead of only matching on the short title.
	match_text TEXT NOT NULL DEFAULT '',
	-- updated_at is when the bot last wrote this row (bookkeeping time) —
	-- it advances every time a poll re-matches an already-known
	-- vulnerability, even one with no real change, so it does not mean
	-- "this vulnerability is new". vuln_updated_at is the vulnerability's
	-- own last-changed time (Modified falling back to Published) and is
	-- what /lookback sorts by; see SearchVulnerabilities.
	updated_at      TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
	vuln_updated_at TIMESTAMP,
	PRIMARY KEY (group_key, source)
);
CREATE INDEX IF NOT EXISTS idx_vulnerability_sources_updated_at ON vulnerability_sources(updated_at);

-- threat_profiles holds the free-text infrastructure/product/area-of-
-- responsibility description a chat/topic has supplied for /threatmodel,
-- so it can be re-run or regenerated later without re-entering it.
CREATE TABLE IF NOT EXISTS threat_profiles (
	chat_id     INTEGER NOT NULL,
	topic_id    INTEGER NOT NULL DEFAULT 0,
	description TEXT NOT NULL,
	updated_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
	PRIMARY KEY (chat_id, topic_id)
);
`

// migrations lists schema changes applied to a database that may already
// exist from before this column was added — CREATE TABLE IF NOT EXISTS in
// schema above only creates missing tables, it doesn't add columns to a
// table that already exists. Each entry is idempotent-safe to re-run (only
// applied if the column is actually missing).
var migrations = []struct {
	table, column, ddl string
}{
	{"vulnerability_sources", "match_text", `ALTER TABLE vulnerability_sources ADD COLUMN match_text TEXT NOT NULL DEFAULT ''`},
	{"vulnerability_sources", "vuln_updated_at", `ALTER TABLE vulnerability_sources ADD COLUMN vuln_updated_at TIMESTAMP`},
}

func applyMigrations(ctx context.Context, db *sql.DB) error {
	for _, m := range migrations {
		has, err := hasColumn(ctx, db, m.table, m.column)
		if err != nil {
			return fmt.Errorf("storage: checking schema for %s.%s: %w", m.table, m.column, err)
		}
		if has {
			continue
		}
		if _, err := db.ExecContext(ctx, m.ddl); err != nil {
			return fmt.Errorf("storage: adding column %s.%s: %w", m.table, m.column, err)
		}
	}
	return nil
}

// hasColumn reports whether table already has column. table and column
// must be trusted, package-internal constants (from the migrations table
// above) — PRAGMA table_info doesn't support parameter binding for the
// table name, so this is a fixed-string query, never built from external
// input.
func hasColumn(ctx context.Context, db *sql.DB, table, column string) (bool, error) {
	rows, err := db.QueryContext(ctx, `PRAGMA table_info(`+table+`)`)
	if err != nil {
		return false, err
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var cid int
		var name, ctype string
		var notNull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notNull, &dflt, &pk); err != nil {
			return false, err
		}
		if name == column {
			return true, nil
		}
	}
	return false, rows.Err()
}

// Store is a SQLite-backed store for bot subscription state.
type Store struct {
	db *sql.DB
}

// Open creates (if needed) and opens the SQLite database at path, ensuring
// the schema exists.
func Open(ctx context.Context, path string) (*Store, error) {
	if dir := filepath.Dir(path); dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("storage: creating directory %s: %w", dir, err)
		}
	}

	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)")
	if err != nil {
		return nil, fmt.Errorf("storage: opening %s: %w", path, err)
	}
	db.SetMaxOpenConns(1) // modernc.org/sqlite: single writer avoids SQLITE_BUSY under WAL

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("storage: connecting to %s: %w", path, err)
	}

	if _, err := db.ExecContext(ctx, schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("storage: applying schema: %w", err)
	}

	if err := applyMigrations(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}

	return &Store{db: db}, nil
}

// Close closes the underlying database handle.
func (s *Store) Close() error {
	return s.db.Close()
}

// AddKeyword registers keyword for the given chat/topic scope. It is a
// no-op if the keyword is already present.
func (s *Store) AddKeyword(ctx context.Context, chatID int64, topicID int, keyword string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO keywords (chat_id, topic_id, keyword) VALUES (?, ?, ?)
		 ON CONFLICT (chat_id, topic_id, keyword) DO NOTHING`,
		chatID, topicID, keyword,
	)
	if err != nil {
		return fmt.Errorf("storage: adding keyword: %w", err)
	}
	return nil
}

// RemoveKeyword removes keyword from the given chat/topic scope. It reports
// whether a row was actually deleted.
func (s *Store) RemoveKeyword(ctx context.Context, chatID int64, topicID int, keyword string) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM keywords WHERE chat_id = ? AND topic_id = ? AND keyword = ?`,
		chatID, topicID, keyword,
	)
	if err != nil {
		return false, fmt.Errorf("storage: removing keyword: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("storage: removing keyword: %w", err)
	}
	return n > 0, nil
}

// ListKeywords returns all keywords registered for the given chat/topic
// scope, ordered alphabetically.
func (s *Store) ListKeywords(ctx context.Context, chatID int64, topicID int) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT keyword FROM keywords WHERE chat_id = ? AND topic_id = ? ORDER BY keyword`,
		chatID, topicID,
	)
	if err != nil {
		return nil, fmt.Errorf("storage: listing keywords: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var keywords []string
	for rows.Next() {
		var kw string
		if err := rows.Scan(&kw); err != nil {
			return nil, fmt.Errorf("storage: scanning keyword: %w", err)
		}
		keywords = append(keywords, kw)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: listing keywords: %w", err)
	}
	return keywords, nil
}

// AddBlacklist adds phrase to chatID/topicID's blacklist — see the
// blacklist table's doc comment for what it does to matching.
func (s *Store) AddBlacklist(ctx context.Context, chatID int64, topicID int, phrase string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO blacklist (chat_id, topic_id, phrase) VALUES (?, ?, ?)
		 ON CONFLICT (chat_id, topic_id, phrase) DO NOTHING`,
		chatID, topicID, phrase,
	)
	if err != nil {
		return fmt.Errorf("storage: adding blacklist entry: %w", err)
	}
	return nil
}

// RemoveBlacklist removes phrase from the given chat/topic scope's
// blacklist. It reports whether a row was actually deleted.
func (s *Store) RemoveBlacklist(ctx context.Context, chatID int64, topicID int, phrase string) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM blacklist WHERE chat_id = ? AND topic_id = ? AND phrase = ?`,
		chatID, topicID, phrase,
	)
	if err != nil {
		return false, fmt.Errorf("storage: removing blacklist entry: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("storage: removing blacklist entry: %w", err)
	}
	return n > 0, nil
}

// ListBlacklist returns every blacklisted term for the given chat/topic
// scope, alphabetically.
func (s *Store) ListBlacklist(ctx context.Context, chatID int64, topicID int) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT phrase FROM blacklist WHERE chat_id = ? AND topic_id = ? ORDER BY phrase`,
		chatID, topicID,
	)
	if err != nil {
		return nil, fmt.Errorf("storage: listing blacklist: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var phrases []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, fmt.Errorf("storage: scanning blacklist entry: %w", err)
		}
		phrases = append(phrases, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: listing blacklist: %w", err)
	}
	return phrases, nil
}

// AddSource enables source for the given chat/topic scope.
func (s *Store) AddSource(ctx context.Context, chatID int64, topicID int, source string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO chat_sources (chat_id, topic_id, source) VALUES (?, ?, ?)
		 ON CONFLICT (chat_id, topic_id, source) DO NOTHING`,
		chatID, topicID, source,
	)
	if err != nil {
		return fmt.Errorf("storage: adding source: %w", err)
	}
	return nil
}

// RemoveSource disables source for the given chat/topic scope. It reports
// whether a row was actually deleted.
func (s *Store) RemoveSource(ctx context.Context, chatID int64, topicID int, source string) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM chat_sources WHERE chat_id = ? AND topic_id = ? AND source = ?`,
		chatID, topicID, source,
	)
	if err != nil {
		return false, fmt.Errorf("storage: removing source: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("storage: removing source: %w", err)
	}
	return n > 0, nil
}

// ListSources returns all sources enabled for the given chat/topic scope,
// ordered alphabetically.
func (s *Store) ListSources(ctx context.Context, chatID int64, topicID int) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT source FROM chat_sources WHERE chat_id = ? AND topic_id = ? ORDER BY source`,
		chatID, topicID,
	)
	if err != nil {
		return nil, fmt.Errorf("storage: listing sources: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var srcs []string
	for rows.Next() {
		var src string
		if err := rows.Scan(&src); err != nil {
			return nil, fmt.Errorf("storage: scanning source: %w", err)
		}
		srcs = append(srcs, src)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: listing sources: %w", err)
	}
	return srcs, nil
}

// ListSourcesWithEnabledAt returns every source enabled for the given
// chat/topic scope, mapped to when it was enabled. Unlike ListSources, it
// is meant for the scanner's own bookkeeping (gating notifications on a
// vulnerability's age relative to when the source was turned on) rather
// than for display.
func (s *Store) ListSourcesWithEnabledAt(ctx context.Context, chatID int64, topicID int) (map[string]time.Time, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT source, enabled_at FROM chat_sources WHERE chat_id = ? AND topic_id = ?`,
		chatID, topicID,
	)
	if err != nil {
		return nil, fmt.Errorf("storage: listing sources: %w", err)
	}
	defer func() { _ = rows.Close() }()

	result := make(map[string]time.Time)
	for rows.Next() {
		var source string
		var enabledAt time.Time
		if err := rows.Scan(&source, &enabledAt); err != nil {
			return nil, fmt.Errorf("storage: scanning source: %w", err)
		}
		result[source] = enabledAt
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: listing sources: %w", err)
	}
	return result, nil
}

// GetThreatProfile returns the saved infrastructure/area-of-responsibility
// description for chatID/topicID, if one has been set via /threatmodel.
func (s *Store) GetThreatProfile(ctx context.Context, chatID int64, topicID int) (string, bool, error) {
	var description string
	err := s.db.QueryRowContext(ctx,
		`SELECT description FROM threat_profiles WHERE chat_id = ? AND topic_id = ?`,
		chatID, topicID,
	).Scan(&description)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("storage: reading threat profile: %w", err)
	}
	return description, true, nil
}

// SetThreatProfile saves (or replaces) chatID/topicID's threat-model
// description.
func (s *Store) SetThreatProfile(ctx context.Context, chatID int64, topicID int, description string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO threat_profiles (chat_id, topic_id, description, updated_at) VALUES (?, ?, ?, CURRENT_TIMESTAMP)
		 ON CONFLICT (chat_id, topic_id) DO UPDATE SET description = excluded.description, updated_at = excluded.updated_at`,
		chatID, topicID, description,
	)
	if err != nil {
		return fmt.Errorf("storage: saving threat profile: %w", err)
	}
	return nil
}

// DeleteThreatProfile removes chatID/topicID's threat-model description, if
// any, reporting whether one existed.
func (s *Store) DeleteThreatProfile(ctx context.Context, chatID int64, topicID int) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM threat_profiles WHERE chat_id = ? AND topic_id = ?`,
		chatID, topicID,
	)
	if err != nil {
		return false, fmt.Errorf("storage: deleting threat profile: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("storage: deleting threat profile: %w", err)
	}
	return n > 0, nil
}

// GetScopeSeverity returns chatID/topicID's minimum severity threshold for
// its default (unblocked) keyword set — models.SeverityAny (no threshold)
// if never set.
func (s *Store) GetScopeSeverity(ctx context.Context, chatID int64, topicID int) (models.SeverityLevel, error) {
	var level int
	err := s.db.QueryRowContext(ctx,
		`SELECT min_severity FROM scope_settings WHERE chat_id = ? AND topic_id = ?`,
		chatID, topicID,
	).Scan(&level)
	if errors.Is(err, sql.ErrNoRows) {
		return models.SeverityAny, nil
	}
	if err != nil {
		return models.SeverityAny, fmt.Errorf("storage: reading scope severity: %w", err)
	}
	return models.SeverityLevel(level), nil
}

// SetScopeSeverity sets chatID/topicID's minimum severity threshold for its
// default (unblocked) keyword set.
func (s *Store) SetScopeSeverity(ctx context.Context, chatID int64, topicID int, level models.SeverityLevel) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO scope_settings (chat_id, topic_id, min_severity) VALUES (?, ?, ?)
		 ON CONFLICT (chat_id, topic_id) DO UPDATE SET min_severity = excluded.min_severity`,
		chatID, topicID, int(level),
	)
	if err != nil {
		return fmt.Errorf("storage: setting scope severity: %w", err)
	}
	return nil
}

// AddBlock creates a new, empty block named name in chatID/topicID.
// Reports a wrapped models.ErrBlockExists if a block with that name
// (matched case-insensitively — the column is COLLATE NOCASE) already
// exists there.
func (s *Store) AddBlock(ctx context.Context, chatID int64, topicID int, name string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO blocks (chat_id, topic_id, name) VALUES (?, ?, ?)`,
		chatID, topicID, name,
	)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return fmt.Errorf("storage: adding block %q: %w", name, models.ErrBlockExists)
		}
		return fmt.Errorf("storage: adding block: %w", err)
	}
	return nil
}

// DeleteBlock removes a block and its keywords (block_keywords cascades via
// its foreign key), reporting whether one existed.
func (s *Store) DeleteBlock(ctx context.Context, chatID int64, topicID int, name string) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM blocks WHERE chat_id = ? AND topic_id = ? AND name = ?`,
		chatID, topicID, name,
	)
	if err != nil {
		return false, fmt.Errorf("storage: deleting block: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("storage: deleting block: %w", err)
	}
	return n > 0, nil
}

// SetBlockSeverity sets name's minimum severity threshold, reporting
// whether a block with that name existed.
func (s *Store) SetBlockSeverity(ctx context.Context, chatID int64, topicID int, name string, level models.SeverityLevel) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE blocks SET min_severity = ? WHERE chat_id = ? AND topic_id = ? AND name = ?`,
		int(level), chatID, topicID, name,
	)
	if err != nil {
		return false, fmt.Errorf("storage: setting block severity: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("storage: setting block severity: %w", err)
	}
	return n > 0, nil
}

// AddBlockKeyword adds keyword to the named block, reporting whether the
// block existed (a keyword can't be added to one that doesn't).
func (s *Store) AddBlockKeyword(ctx context.Context, chatID int64, topicID int, name, keyword string) (bool, error) {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO block_keywords (block_id, keyword)
		 SELECT id, ? FROM blocks WHERE chat_id = ? AND topic_id = ? AND name = ?
		 ON CONFLICT (block_id, keyword) DO NOTHING`,
		keyword, chatID, topicID, name,
	)
	if err != nil {
		return false, fmt.Errorf("storage: adding block keyword: %w", err)
	}
	// A duplicate keyword hits ON CONFLICT DO NOTHING (0 rows affected)
	// despite the block existing, so existence is checked separately
	// rather than trusting RowsAffected here.
	exists, err := s.blockExists(ctx, chatID, topicID, name)
	if err != nil {
		return false, err
	}
	return exists, nil
}

// RemoveBlockKeyword removes keyword from the named block, reporting
// whether it was actually present.
func (s *Store) RemoveBlockKeyword(ctx context.Context, chatID int64, topicID int, name, keyword string) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM block_keywords WHERE keyword = ? AND block_id = (
		 	SELECT id FROM blocks WHERE chat_id = ? AND topic_id = ? AND name = ?
		 )`,
		keyword, chatID, topicID, name,
	)
	if err != nil {
		return false, fmt.Errorf("storage: removing block keyword: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("storage: removing block keyword: %w", err)
	}
	return n > 0, nil
}

func (s *Store) blockExists(ctx context.Context, chatID int64, topicID int, name string) (bool, error) {
	var exists int
	err := s.db.QueryRowContext(ctx,
		`SELECT 1 FROM blocks WHERE chat_id = ? AND topic_id = ? AND name = ?`,
		chatID, topicID, name,
	).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("storage: checking block existence: %w", err)
	}
	return true, nil
}

// ListBlocks returns every block defined for chatID/topicID, each fully
// populated with its keywords, ordered by name.
func (s *Store) ListBlocks(ctx context.Context, chatID int64, topicID int) ([]models.Block, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT b.name, b.min_severity, bk.keyword
		 FROM blocks b
		 LEFT JOIN block_keywords bk ON bk.block_id = b.id
		 WHERE b.chat_id = ? AND b.topic_id = ?
		 ORDER BY b.name, bk.keyword`,
		chatID, topicID,
	)
	if err != nil {
		return nil, fmt.Errorf("storage: listing blocks: %w", err)
	}
	defer func() { _ = rows.Close() }()

	order := make([]string, 0)
	byName := make(map[string]*models.Block)
	for rows.Next() {
		var name string
		var minSeverity int
		var keyword sql.NullString
		if err := rows.Scan(&name, &minSeverity, &keyword); err != nil {
			return nil, fmt.Errorf("storage: scanning block: %w", err)
		}
		blk, ok := byName[name]
		if !ok {
			blk = &models.Block{Name: name, MinSeverity: models.SeverityLevel(minSeverity)}
			byName[name] = blk
			order = append(order, name)
		}
		if keyword.Valid {
			blk.Keywords = append(blk.Keywords, keyword.String)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: listing blocks: %w", err)
	}

	out := make([]models.Block, 0, len(order))
	for _, name := range order {
		out = append(out, *byName[name])
	}
	return out, nil
}

// ListScopes returns every chat/topic scope that has at least one keyword
// or block registered, each populated with its keywords, severity
// threshold, blocks, and enabled sources. It is used by the scanner to
// match freshly fetched vulnerabilities.
func (s *Store) ListScopes(ctx context.Context) ([]models.Scope, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT chat_id, topic_id FROM keywords
		 UNION
		 SELECT chat_id, topic_id FROM blocks
		 ORDER BY chat_id, topic_id`,
	)
	if err != nil {
		return nil, fmt.Errorf("storage: listing scopes: %w", err)
	}
	defer func() { _ = rows.Close() }()

	type key struct {
		chatID  int64
		topicID int
	}
	var keys []key
	for rows.Next() {
		var k key
		if err := rows.Scan(&k.chatID, &k.topicID); err != nil {
			return nil, fmt.Errorf("storage: scanning scope: %w", err)
		}
		keys = append(keys, k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: listing scopes: %w", err)
	}

	scopes := make([]models.Scope, 0, len(keys))
	for _, k := range keys {
		kws, err := s.ListKeywords(ctx, k.chatID, k.topicID)
		if err != nil {
			return nil, err
		}
		minSeverity, err := s.GetScopeSeverity(ctx, k.chatID, k.topicID)
		if err != nil {
			return nil, err
		}
		blocks, err := s.ListBlocks(ctx, k.chatID, k.topicID)
		if err != nil {
			return nil, err
		}
		blacklist, err := s.ListBlacklist(ctx, k.chatID, k.topicID)
		if err != nil {
			return nil, err
		}
		srcs, err := s.ListSourcesWithEnabledAt(ctx, k.chatID, k.topicID)
		if err != nil {
			return nil, err
		}
		scopes = append(scopes, models.Scope{
			ChatID:      k.chatID,
			TopicID:     k.topicID,
			Keywords:    kws,
			MinSeverity: minSeverity,
			Blocks:      blocks,
			Blacklist:   blacklist,
			Sources:     srcs,
		})
	}
	return scopes, nil
}

// IsSeen reports whether vulnID has already been delivered to the given
// chat/topic scope.
func (s *Store) IsSeen(ctx context.Context, chatID int64, topicID int, vulnID string) (bool, error) {
	var exists int
	err := s.db.QueryRowContext(ctx,
		`SELECT 1 FROM seen_vulnerabilities WHERE chat_id = ? AND topic_id = ? AND vuln_id = ?`,
		chatID, topicID, vulnID,
	).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("storage: checking seen state: %w", err)
	}
	return true, nil
}

// MarkSeen records that vulnID has been delivered to the given chat/topic
// scope, so it is not delivered again.
func (s *Store) MarkSeen(ctx context.Context, chatID int64, topicID int, vulnID string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO seen_vulnerabilities (chat_id, topic_id, vuln_id) VALUES (?, ?, ?)
		 ON CONFLICT (chat_id, topic_id, vuln_id) DO NOTHING`,
		chatID, topicID, vulnID,
	)
	if err != nil {
		return fmt.Errorf("storage: marking seen: %w", err)
	}
	return nil
}

// GetProviderState returns the last persisted opaque polling cursor for
// source, and false if none has been stored yet.
func (s *Store) GetProviderState(ctx context.Context, source string) ([]byte, bool, error) {
	var state []byte
	err := s.db.QueryRowContext(ctx,
		`SELECT state FROM provider_state WHERE source = ?`, source,
	).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("storage: reading provider state: %w", err)
	}
	return state, true, nil
}

// SetProviderState persists the opaque polling cursor for source.
func (s *Store) SetProviderState(ctx context.Context, source string, state []byte) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO provider_state (source, state, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP)
		 ON CONFLICT (source) DO UPDATE SET state = excluded.state, updated_at = excluded.updated_at`,
		source, state,
	)
	if err != nil {
		return fmt.Errorf("storage: saving provider state: %w", err)
	}
	return nil
}

// ProviderLastRun returns when source's state was last updated, and false
// if it has never run.
func (s *Store) ProviderLastRun(ctx context.Context, source string) (time.Time, bool, error) {
	var t time.Time
	err := s.db.QueryRowContext(ctx,
		`SELECT updated_at FROM provider_state WHERE source = ?`, source,
	).Scan(&t)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, fmt.Errorf("storage: reading provider last run: %w", err)
	}
	return t, true, nil
}

// UpsertVulnerabilitySource records that source reports the vulnerability
// identified by groupKey (under its own vulnID/title/url/matchText), for
// later cross-referencing and for /lookback search. Calling it again for
// the same (groupKey, source) pair refreshes the stored details rather
// than duplicating the row.
// UpsertVulnerabilitySource records that source reports groupKey.
// vulnUpdated is the vulnerability's own last-changed time (typically
// models.Vulnerability.Timestamp()) — distinct from the row's updated_at,
// which tracks when the bot wrote it and is not what /lookback should sort
// by. A zero vulnUpdated is stored as NULL, so SearchVulnerabilities falls
// back to updated_at for it rather than sorting it as the epoch.
func (s *Store) UpsertVulnerabilitySource(ctx context.Context, groupKey, source, vulnID, title, url, matchText string, vulnUpdated time.Time) error {
	var vulnUpdatedArg any
	if !vulnUpdated.IsZero() {
		vulnUpdatedArg = vulnUpdated
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO vulnerability_sources (group_key, source, vuln_id, title, url, match_text, updated_at, vuln_updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, ?)
		 ON CONFLICT (group_key, source) DO UPDATE SET
		 	vuln_id = excluded.vuln_id, title = excluded.title, url = excluded.url,
		 	match_text = excluded.match_text, updated_at = excluded.updated_at,
		 	vuln_updated_at = excluded.vuln_updated_at`,
		groupKey, source, vulnID, title, url, matchText, vulnUpdatedArg,
	)
	if err != nil {
		return fmt.Errorf("storage: upserting vulnerability source: %w", err)
	}
	return nil
}

// Prune deletes bookkeeping rows older than cutoff from
// seen_vulnerabilities and vulnerability_sources — the two tables that
// otherwise grow without bound over the lifetime of the bot. It's safe to
// prune aggressively: seen_vulnerabilities only exists to avoid re-sending
// a notification, and vulnerability_sources only exists to cross-reference
// one; neither is needed once a vulnerability is old enough that no
// provider's incremental window could possibly re-offer it (see
// internal/config's Storage.Retention doc for sizing guidance).
func (s *Store) Prune(ctx context.Context, cutoff time.Time) (seenRemoved, sourcesRemoved int64, err error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM seen_vulnerabilities WHERE seen_at < ?`, cutoff)
	if err != nil {
		return 0, 0, fmt.Errorf("storage: pruning seen_vulnerabilities: %w", err)
	}
	seenRemoved, err = res.RowsAffected()
	if err != nil {
		return 0, 0, fmt.Errorf("storage: pruning seen_vulnerabilities: %w", err)
	}

	res, err = s.db.ExecContext(ctx, `DELETE FROM vulnerability_sources WHERE updated_at < ?`, cutoff)
	if err != nil {
		return seenRemoved, 0, fmt.Errorf("storage: pruning vulnerability_sources: %w", err)
	}
	sourcesRemoved, err = res.RowsAffected()
	if err != nil {
		return seenRemoved, 0, fmt.Errorf("storage: pruning vulnerability_sources: %w", err)
	}

	return seenRemoved, sourcesRemoved, nil
}

// Vacuum reclaims disk space freed by Prune's deletions. SQLite's VACUUM
// rewrites the entire database file, so this is relatively expensive
// (though fast in absolute terms for the sub-gigabyte sizes this bot is
// designed to stay under) and should be called on a coarser cadence than
// Prune itself, not after every single deletion.
func (s *Store) Vacuum(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `VACUUM`); err != nil {
		return fmt.Errorf("storage: vacuuming database: %w", err)
	}
	return nil
}

// ListVulnerabilitySources returns every source known to report groupKey,
// ordered by source name, for building a notification's cross-reference
// list ("also see: ...").
func (s *Store) ListVulnerabilitySources(ctx context.Context, groupKey string) ([]models.Ref, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT source, vuln_id, title, url FROM vulnerability_sources WHERE group_key = ? ORDER BY source`,
		groupKey,
	)
	if err != nil {
		return nil, fmt.Errorf("storage: listing vulnerability sources: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var refs []models.Ref
	for rows.Next() {
		var ref models.Ref
		if err := rows.Scan(&ref.Source, &ref.ID, &ref.Title, &ref.URL); err != nil {
			return nil, fmt.Errorf("storage: scanning vulnerability source: %w", err)
		}
		refs = append(refs, ref)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: listing vulnerability sources: %w", err)
	}
	return refs, nil
}

// SearchVulnerabilities returns every distinct GroupKey in
// vulnerability_sources whose stored match_text contains at least one of
// keywords (case-insensitive substring, same semantics as
// models.Scope.Matches), newest-first by the most recent update across all
// of that group's sources. It's the backing query for the /lookback
// command: unlike live scanning, it searches everything ever recorded —
// including vulnerabilities that predated a scope's subscription and so
// were deliberately never sent as a notification (see
// Scope.PredatesSubscription) — so a chat can browse its full keyword
// history on demand instead of only what happened to arrive after they
// subscribed.
func (s *Store) SearchVulnerabilities(ctx context.Context, chatID int64, topicID int, keywords []string) ([]models.LookbackResult, error) {
	lowerKeywords := make([]string, 0, len(keywords))
	for _, kw := range keywords {
		if kw = strings.ToLower(strings.TrimSpace(kw)); kw != "" {
			lowerKeywords = append(lowerKeywords, kw)
		}
	}
	if len(lowerKeywords) == 0 {
		return nil, nil
	}

	blacklist, err := s.ListBlacklist(ctx, chatID, topicID)
	if err != nil {
		return nil, err
	}
	lowerBlacklist := make([]string, len(blacklist))
	for i, b := range blacklist {
		lowerBlacklist[i] = strings.ToLower(b)
	}

	rows, err := s.db.QueryContext(ctx,
		`SELECT group_key, source, title, url, match_text, updated_at, vuln_updated_at
		 FROM vulnerability_sources ORDER BY group_key, source`,
	)
	if err != nil {
		return nil, fmt.Errorf("storage: searching vulnerabilities: %w", err)
	}
	defer func() { _ = rows.Close() }()

	type group struct {
		result     models.LookbackResult
		matchTexts []string
	}
	order := make([]string, 0)
	groups := make(map[string]*group)

	for rows.Next() {
		var groupKey, source, title, url, matchText string
		var updatedAt time.Time
		var vulnUpdatedAt sql.NullTime
		if err := rows.Scan(&groupKey, &source, &title, &url, &matchText, &updatedAt, &vulnUpdatedAt); err != nil {
			return nil, fmt.Errorf("storage: scanning vulnerability: %w", err)
		}
		effective := updatedAt
		if vulnUpdatedAt.Valid {
			effective = vulnUpdatedAt.Time
		}

		g, ok := groups[groupKey]
		if !ok {
			g = &group{result: models.LookbackResult{GroupKey: groupKey, Title: title, URL: url}}
			groups[groupKey] = g
			order = append(order, groupKey)
		}
		g.result.Sources = append(g.result.Sources, source)
		g.matchTexts = append(g.matchTexts, matchText)
		if effective.After(g.result.Updated) {
			g.result.Updated = effective
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: searching vulnerabilities: %w", err)
	}

	out := make([]models.LookbackResult, 0, len(order))
	for _, key := range order {
		g := groups[key]
		if !matchesAnyKeyword(g.matchTexts, lowerKeywords) {
			continue
		}

		notified, err := s.IsSeen(ctx, chatID, topicID, key)
		if err != nil {
			return nil, err
		}
		g.result.Notified = notified
		g.result.Blacklisted = len(lowerBlacklist) > 0 && matchesAnyKeyword(g.matchTexts, lowerBlacklist)

		out = append(out, g.result)
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Updated.After(out[j].Updated) })

	return out, nil
}

// matchesAnyKeyword reports whether any of matchTexts contains any of
// lowerKeywords (both already lowercased where required — matchTexts are
// lowercased here, lowerKeywords must already be).
func matchesAnyKeyword(matchTexts, lowerKeywords []string) bool {
	for _, text := range matchTexts {
		lower := strings.ToLower(text)
		for _, kw := range lowerKeywords {
			if strings.Contains(lower, kw) {
				return true
			}
		}
	}
	return false
}
