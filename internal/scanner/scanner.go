// Package scanner implements the background polling loop that fetches
// vulnerabilities from registered sources and dispatches notifications to
// chats/topics whose keywords match.
package scanner

import (
	"context"
	"log/slog"
	"time"

	"github.com/alexereshkin/cvegochibot/internal/models"
	"github.com/alexereshkin/cvegochibot/internal/sources"
)

// Store is the persistence interface the scanner depends on.
type Store interface {
	ListScopes(ctx context.Context) ([]models.Scope, error)
	// IsSeen and MarkSeen are keyed by a vulnerability's GroupKey, not its
	// per-source ID, so the same underlying CVE reported by more than one
	// source is only ever notified once per scope.
	IsSeen(ctx context.Context, chatID int64, topicID int, groupKey string) (bool, error)
	MarkSeen(ctx context.Context, chatID int64, topicID int, groupKey string) error
	GetProviderState(ctx context.Context, source string) ([]byte, bool, error)
	SetProviderState(ctx context.Context, source string, state []byte) error
	ProviderLastRun(ctx context.Context, source string) (time.Time, bool, error)
	// UpsertVulnerabilitySource and ListVulnerabilitySources maintain the
	// cross-reference used to tell a scope which sources report a given
	// GroupKey, so a notification can list all of them.
	UpsertVulnerabilitySource(ctx context.Context, groupKey, source, vulnID, title, url, matchText string, vulnUpdated time.Time) error
	ListVulnerabilitySources(ctx context.Context, groupKey string) ([]models.Ref, error)
	// QueueDigest, ListDigestScopes, ListDigestQueue, and
	// ClearDigestQueueItems manage vulnerabilities matched at
	// models.TierDigest — see notifyScope and RunDigest.
	QueueDigest(ctx context.Context, chatID int64, topicID int, groupKey, block, keyword string) error
	ListDigestScopes(ctx context.Context) ([]models.ScopeKey, error)
	ListDigestQueue(ctx context.Context, chatID int64, topicID int) ([]models.DigestEntry, error)
	// ClearDigestQueueItems removes exactly groupKeys from chatID/topicID's
	// queue — scoped to what a digest send actually included, not a blanket
	// clear of everything currently queued, so an item queued concurrently
	// by the poll loop between sendDueDigests' read and this call survives
	// to be picked up on the next cycle instead of being silently dropped.
	ClearDigestQueueItems(ctx context.Context, chatID int64, topicID int, groupKeys []string) error
}

// Notifier delivers matched vulnerabilities to a specific chat/topic, either
// one at a time as they're found (Notify, for models.TierInstant matches) or
// batched (NotifyDigest, for models.TierDigest matches accumulated since the
// last digest — see Scanner.RunDigest). related lists every other source
// (if any) that reports the same underlying vulnerability, known at the
// time of notifying. platform (see models.PlatformForChatID) identifies
// which frontend chatID/topicID actually belongs to — a single Notifier
// implementing multiple platforms (or a router dispatching to one
// implementation per platform) uses it to know where/how to actually
// deliver the message; an implementation backing only one platform may
// ignore it.
type Notifier interface {
	Notify(ctx context.Context, platform string, chatID int64, topicID int, match models.MatchResult, v models.Vulnerability, related []models.Ref) error
	NotifyDigest(ctx context.Context, platform string, chatID int64, topicID int, entries []models.DigestEntry) error
}

// Scanner periodically polls registered providers and dispatches
// notifications for vulnerabilities matching each chat/topic scope's
// keywords.
type Scanner struct {
	store     Store
	registry  *sources.Registry
	notifier  Notifier
	logger    *slog.Logger
	tick      time.Duration
	intervals map[string]time.Duration

	// notifyRetryDelay is notifyWithRetry's base backoff, exposed as a
	// field (rather than a constant) purely so tests can shrink it; New
	// always sets the real default.
	notifyRetryDelay time.Duration
}

// New builds a Scanner.
//
// tick is how often the scanner wakes up to check whether any provider is
// due to run. intervals gives each provider's own minimum refresh interval
// (e.g. NVD every 15 minutes, FSTEC BDU once a day); a provider with no
// entry, or an entry of 0, is checked on every tick.
func New(store Store, registry *sources.Registry, notifier Notifier, tick time.Duration, intervals map[string]time.Duration, logger *slog.Logger) *Scanner {
	if logger == nil {
		logger = slog.Default()
	}
	return &Scanner{
		store:            store,
		registry:         registry,
		notifier:         notifier,
		logger:           logger,
		tick:             tick,
		intervals:        intervals,
		notifyRetryDelay: notifyRetryBaseDelay,
	}
}

// Run polls due providers immediately and then again on every tick, until
// ctx is cancelled.
func (s *Scanner) Run(ctx context.Context) {
	s.pollDue(ctx)

	ticker := time.NewTicker(s.tick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.pollDue(ctx)
		}
	}
}

func (s *Scanner) pollDue(ctx context.Context) {
	for _, p := range s.registry.All() {
		lastRun, ran, err := s.store.ProviderLastRun(ctx, p.Name())
		if err != nil {
			s.logger.Error("checking provider last run", "provider", p.Name(), "error", err)
			continue
		}
		if ran {
			if interval := s.intervals[p.Name()]; interval > 0 && time.Since(lastRun) < interval {
				continue
			}
		}
		s.pollProvider(ctx, p)
	}
}

func (s *Scanner) pollProvider(ctx context.Context, p sources.Provider) {
	state, _, err := s.store.GetProviderState(ctx, p.Name())
	if err != nil {
		s.logger.Error("loading provider state", "provider", p.Name(), "error", err)
		return
	}

	vulns, newState, err := p.Fetch(ctx, state)
	if err != nil {
		s.logger.Error("fetching from provider", "provider", p.Name(), "error", err)
		return
	}

	s.logger.Info("polled provider", "provider", p.Name(), "count", len(vulns))

	// Notify before persisting the new cursor. For providers with a
	// strictly-advancing incremental window (NVD), a vulnerability fetched
	// this cycle is never returned again by a later fetch, so committing
	// the cursor before attempting delivery would mean a crash (or a
	// ListScopes failure) here loses this whole batch permanently instead
	// of retrying it next run. notifyScope additionally retries an
	// individual failed Notify call a few times, to shrink (though not
	// eliminate — a per-scope failure doesn't hold back the cursor) the
	// window in which a single transient send failure drops one scope's
	// copy of one vulnerability.
	if len(vulns) > 0 {
		scopes, err := s.store.ListScopes(ctx)
		if err != nil {
			s.logger.Error("listing scopes; provider cursor not advanced, will retry this batch next poll", "provider", p.Name(), "error", err)
			return
		}

		for _, scope := range scopes {
			if !scope.HasSource(p.Name()) {
				continue
			}
			s.notifyScope(ctx, scope, vulns)
		}
	}

	if err := s.store.SetProviderState(ctx, p.Name(), newState); err != nil {
		s.logger.Error("saving provider state", "provider", p.Name(), "error", err)
	}
}

func (s *Scanner) notifyScope(ctx context.Context, scope models.Scope, vulns []models.Vulnerability) {
	for _, v := range vulns {
		match, tier := scope.Matches(v)
		if tier == models.TierNone {
			continue
		}

		groupKey := v.GroupKey()

		// Record this source's report against the group, regardless of
		// whether this particular scope ends up notified about it, so a
		// later report of the same vulnerability from a different source
		// (or a different scope's earlier report) can be cross-referenced
		// — this is what lets a single notification list every source
		// that covers a vulnerability instead of sending one message per
		// source.
		if err := s.store.UpsertVulnerabilitySource(ctx, groupKey, v.Source, v.ID, v.Title, v.URL, v.MatchText(), v.Timestamp()); err != nil {
			s.logger.Error("recording vulnerability source", "group_key", groupKey, "source", v.Source, "error", err)
		}

		if scope.PredatesSubscription(v) {
			// Known to have last changed before this scope enabled v's
			// source: it's backlog the source dumped on us (FSTEC BDU
			// re-sends its whole history every poll), not a fresh event.
			// Mark it seen so it isn't reconsidered every cycle, but don't
			// alert on it.
			if err := s.store.MarkSeen(ctx, scope.ChatID, scope.TopicID, groupKey); err != nil {
				s.logger.Error("marking pre-subscription vuln seen", "chat_id", scope.ChatID, "topic_id", scope.TopicID, "group_key", groupKey, "error", err)
			}
			continue
		}

		seen, err := s.store.IsSeen(ctx, scope.ChatID, scope.TopicID, groupKey)
		if err != nil {
			s.logger.Error("checking seen state", "chat_id", scope.ChatID, "topic_id", scope.TopicID, "group_key", groupKey, "error", err)
			continue
		}
		if seen {
			// Either this scope already saw this vulnerability from
			// another source, or from this same source on an earlier
			// poll. Either way, no second notification — this is the
			// cross-source deduplication.
			continue
		}

		if tier == models.TierDigest {
			// Held for the scope's next digest instead of an instant
			// notification — see Scanner.RunDigest. Marked seen right away
			// (mirroring the PredatesSubscription branch above, not the
			// instant path below): digest_queue's primary key on
			// (chat_id, topic_id, group_key) already makes a re-match
			// before the digest goes out a harmless no-op, so there's no
			// correctness reason to defer this until actual send, and doing
			// it now avoids re-attempting QueueDigest on every poll between
			// now and the next digest cycle.
			if err := s.store.QueueDigest(ctx, scope.ChatID, scope.TopicID, groupKey, match.Block, match.Keyword); err != nil {
				s.logger.Error("queuing digest item", "chat_id", scope.ChatID, "topic_id", scope.TopicID, "group_key", groupKey, "error", err)
				continue // do not mark seen — retry queuing next poll
			}
			if err := s.store.MarkSeen(ctx, scope.ChatID, scope.TopicID, groupKey); err != nil {
				s.logger.Error("marking seen (digest)", "chat_id", scope.ChatID, "topic_id", scope.TopicID, "group_key", groupKey, "error", err)
			}
			continue
		}

		related, err := s.store.ListVulnerabilitySources(ctx, groupKey)
		if err != nil {
			s.logger.Error("listing vulnerability sources", "group_key", groupKey, "error", err)
			// Not fatal to sending the notification itself — proceed
			// without cross-reference links rather than dropping it.
		}

		if err := s.notifyWithRetry(ctx, scope.Platform, scope.ChatID, scope.TopicID, match, v, related); err != nil {
			// Since the provider cursor is only advanced after this whole
			// batch is processed (see pollProvider), a source with a
			// re-fetchable/overlapping window will offer this vulnerability
			// again next poll. A strictly-advancing incremental source
			// (NVD) will not: this scope permanently misses it. Logged at
			// this level deliberately, so it's not mistaken for routine
			// noise.
			s.logger.Error("notifying chat: all retries exhausted, this vulnerability may not be re-offered", "chat_id", scope.ChatID, "topic_id", scope.TopicID, "group_key", groupKey, "source", v.Source, "error", err)
			continue // do not mark seen
		}

		if err := s.store.MarkSeen(ctx, scope.ChatID, scope.TopicID, groupKey); err != nil {
			s.logger.Error("marking seen", "chat_id", scope.ChatID, "topic_id", scope.TopicID, "group_key", groupKey, "error", err)
		}
	}
}

// RunDigest sends any scope's queued digest items immediately, then again
// on a fixed interval, until ctx is cancelled — same immediate-then-ticker
// shape as Run and cmd/bot/main.go's runHousekeeping, so a scope with a
// backlog from before a restart doesn't wait up to a full interval to see
// it. A non-positive interval disables digest sending entirely — items
// still queue (see notifyScope) but are never sent, same disable
// convention as runHousekeeping.
func (s *Scanner) RunDigest(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		return
	}

	s.sendDueDigests(ctx)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.sendDueDigests(ctx)
		}
	}
}

// sendDueDigests sends every scope's currently-queued digest in one pass.
// A scope whose send fails keeps its queue intact for the next tick (no
// retry-with-backoff within this pass — the next RunDigest tick is the
// retry) and does not block other scopes' digests from going out.
func (s *Scanner) sendDueDigests(ctx context.Context) {
	scopes, err := s.store.ListDigestScopes(ctx)
	if err != nil {
		s.logger.Error("listing digest scopes", "error", err)
		return
	}

	for _, sc := range scopes {
		entries, err := s.store.ListDigestQueue(ctx, sc.ChatID, sc.TopicID)
		if err != nil {
			s.logger.Error("listing digest queue", "chat_id", sc.ChatID, "topic_id", sc.TopicID, "error", err)
			continue
		}
		if len(entries) == 0 {
			continue
		}

		if err := s.notifier.NotifyDigest(ctx, sc.Platform, sc.ChatID, sc.TopicID, entries); err != nil {
			s.logger.Error("sending digest: queue kept intact, will retry next cycle", "chat_id", sc.ChatID, "topic_id", sc.TopicID, "count", len(entries), "error", err)
			continue
		}

		// Clear exactly what was just sent, not everything currently
		// queued for the scope — an item queued by the poll loop after
		// ListDigestQueue read above (and before this line runs) must
		// survive to be picked up on the next cycle, not be deleted here
		// without ever having been included in a sent digest.
		sentKeys := make([]string, len(entries))
		for i, e := range entries {
			sentKeys[i] = e.GroupKey
		}
		if err := s.store.ClearDigestQueueItems(ctx, sc.ChatID, sc.TopicID, sentKeys); err != nil {
			s.logger.Error("clearing digest queue after send", "chat_id", sc.ChatID, "topic_id", sc.TopicID, "error", err)
		}
	}
}

// notifyMaxAttempts bounds notifyWithRetry's attempts; notifyRetryBaseDelay
// is the real-world default for Scanner.notifyRetryDelay (1s, then 2s
// between the 3 attempts).
const (
	notifyMaxAttempts    = 3
	notifyRetryBaseDelay = time.Second
)

// notifyWithRetry calls Notify, retrying a failure a few times with
// exponential backoff before giving up. This exists because a single
// transient error (a network blip, a momentary Telegram rate limit) is far
// more likely than a sustained one, and — for providers whose fetch cursor
// strictly advances — a delivery that never succeeds this cycle may never
// be re-offered at all (see pollProvider).
func (s *Scanner) notifyWithRetry(ctx context.Context, platform string, chatID int64, topicID int, match models.MatchResult, v models.Vulnerability, related []models.Ref) error {
	var lastErr error
	delay := s.notifyRetryDelay
	for attempt := 1; attempt <= notifyMaxAttempts; attempt++ {
		lastErr = s.notifier.Notify(ctx, platform, chatID, topicID, match, v, related)
		if lastErr == nil {
			return nil
		}
		if attempt == notifyMaxAttempts {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
		delay *= 2
	}
	return lastErr
}
