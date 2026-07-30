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
	"time"

	_ "modernc.org/sqlite" // registers the "sqlite" database/sql driver

	"github.com/alexereshkin/cvegochibot/internal/models"
)

const schema = `
CREATE TABLE IF NOT EXISTS keywords (
	chat_id    INTEGER NOT NULL,
	topic_id   INTEGER NOT NULL DEFAULT 0,
	keyword    TEXT NOT NULL COLLATE NOCASE,
	created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
	PRIMARY KEY (chat_id, topic_id, keyword)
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
	updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
	PRIMARY KEY (group_key, source)
);
CREATE INDEX IF NOT EXISTS idx_vulnerability_sources_updated_at ON vulnerability_sources(updated_at);
`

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

// ListScopes returns every chat/topic scope that has at least one keyword
// registered, each populated with its keywords and enabled sources. It is
// used by the scanner to match freshly fetched vulnerabilities.
func (s *Store) ListScopes(ctx context.Context) ([]models.Scope, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT DISTINCT chat_id, topic_id FROM keywords ORDER BY chat_id, topic_id`,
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
		srcs, err := s.ListSourcesWithEnabledAt(ctx, k.chatID, k.topicID)
		if err != nil {
			return nil, err
		}
		scopes = append(scopes, models.Scope{
			ChatID:   k.chatID,
			TopicID:  k.topicID,
			Keywords: kws,
			Sources:  srcs,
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
// identified by groupKey (under its own vulnID/title/url), for later
// cross-referencing. Calling it again for the same (groupKey, source) pair
// refreshes the stored details rather than duplicating the row.
func (s *Store) UpsertVulnerabilitySource(ctx context.Context, groupKey, source, vulnID, title, url string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO vulnerability_sources (group_key, source, vuln_id, title, url, updated_at)
		 VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
		 ON CONFLICT (group_key, source) DO UPDATE SET
		 	vuln_id = excluded.vuln_id, title = excluded.title, url = excluded.url, updated_at = excluded.updated_at`,
		groupKey, source, vulnID, title, url,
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
