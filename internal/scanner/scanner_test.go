package scanner

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/alexereshkin/cvegochibot/internal/models"
	"github.com/alexereshkin/cvegochibot/internal/sources"
)

func newTestRegistry(p sources.Provider) *sources.Registry {
	return sources.NewRegistry(p)
}

type fakeStore struct {
	mu          sync.Mutex
	scopes      []models.Scope
	seen        map[string]bool
	state       map[string][]byte
	lastRun     map[string]time.Time
	ran         map[string]bool
	markCall    int
	vulnSources map[string][]models.Ref // groupKey -> refs, insertion order

	digestQueue      map[models.ScopeKey][]models.DigestEntry
	queueDigestErr   error // if set, every QueueDigest call fails with this
	clearDigestCalls int
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		seen:        make(map[string]bool),
		state:       make(map[string][]byte),
		lastRun:     make(map[string]time.Time),
		ran:         make(map[string]bool),
		vulnSources: make(map[string][]models.Ref),
		digestQueue: make(map[models.ScopeKey][]models.DigestEntry),
	}
}

func (f *fakeStore) ListScopes(context.Context) ([]models.Scope, error) {
	return f.scopes, nil
}

func (f *fakeStore) IsSeen(_ context.Context, chatID int64, topicID int, vulnID string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.seen[key(chatID, topicID, vulnID)], nil
}

func (f *fakeStore) MarkSeen(_ context.Context, chatID int64, topicID int, vulnID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seen[key(chatID, topicID, vulnID)] = true
	f.markCall++
	return nil
}

func (f *fakeStore) GetProviderState(_ context.Context, source string) ([]byte, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.state[source]
	return s, ok, nil
}

func (f *fakeStore) SetProviderState(_ context.Context, source string, state []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.state[source] = state
	f.lastRun[source] = time.Now()
	f.ran[source] = true
	return nil
}

func (f *fakeStore) ProviderLastRun(_ context.Context, source string) (time.Time, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastRun[source], f.ran[source], nil
}

func (f *fakeStore) UpsertVulnerabilitySource(_ context.Context, groupKey, source, vulnID, title, url, _ string, _ time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	refs := f.vulnSources[groupKey]
	for i, ref := range refs {
		if ref.Source == source {
			refs[i] = models.Ref{Source: source, ID: vulnID, Title: title, URL: url}
			return nil
		}
	}
	f.vulnSources[groupKey] = append(refs, models.Ref{Source: source, ID: vulnID, Title: title, URL: url})
	return nil
}

func (f *fakeStore) ListVulnerabilitySources(_ context.Context, groupKey string) ([]models.Ref, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]models.Ref, len(f.vulnSources[groupKey]))
	copy(out, f.vulnSources[groupKey])
	return out, nil
}

func (f *fakeStore) QueueDigest(_ context.Context, chatID int64, topicID int, groupKey, block, keyword string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.queueDigestErr != nil {
		return f.queueDigestErr
	}
	k := models.ScopeKey{ChatID: chatID, TopicID: topicID}
	for _, e := range f.digestQueue[k] {
		if e.GroupKey == groupKey {
			return nil // idempotent, matching the real ON CONFLICT DO NOTHING
		}
	}
	title, url := "", ""
	if refs := f.vulnSources[groupKey]; len(refs) > 0 {
		title, url = refs[0].Title, refs[0].URL
	}
	f.digestQueue[k] = append(f.digestQueue[k], models.DigestEntry{GroupKey: groupKey, Title: title, URL: url, Block: block, Keyword: keyword})
	return nil
}

func (f *fakeStore) ListDigestScopes(context.Context) ([]models.ScopeKey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []models.ScopeKey
	for k, entries := range f.digestQueue {
		if len(entries) > 0 {
			// Mirrors storage.Store.ListDigestScopes: Platform is derived
			// from ChatID (see models.PlatformForChatID), not stored
			// independently — so digestQueue's keys stay ChatID/TopicID
			// only everywhere else in this fake, exactly like the real
			// digest_queue table's actual key shape.
			k.Platform = models.PlatformForChatID(k.ChatID)
			out = append(out, k)
		}
	}
	return out, nil
}

func (f *fakeStore) ListDigestQueue(_ context.Context, chatID int64, topicID int) ([]models.DigestEntry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	src := f.digestQueue[models.ScopeKey{ChatID: chatID, TopicID: topicID}]
	out := make([]models.DigestEntry, len(src))
	copy(out, src)
	return out, nil
}

func (f *fakeStore) ClearDigestQueueItems(_ context.Context, chatID int64, topicID int, groupKeys []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.clearDigestCalls++
	if len(groupKeys) == 0 {
		return nil
	}
	remove := make(map[string]bool, len(groupKeys))
	for _, gk := range groupKeys {
		remove[gk] = true
	}
	k := models.ScopeKey{ChatID: chatID, TopicID: topicID}
	var kept []models.DigestEntry
	for _, e := range f.digestQueue[k] {
		if !remove[e.GroupKey] {
			kept = append(kept, e)
		}
	}
	f.digestQueue[k] = kept
	return nil
}

func key(chatID int64, topicID int, vulnID string) string {
	return fmt.Sprintf("%d/%d/%s", chatID, topicID, vulnID)
}

type fakeProvider struct {
	name  string
	vulns []models.Vulnerability
	err   error
	calls int
	mu    sync.Mutex
}

func (p *fakeProvider) Name() string { return p.name }

func (p *fakeProvider) Fetch(_ context.Context, state []byte) ([]models.Vulnerability, []byte, error) {
	p.mu.Lock()
	p.calls++
	p.mu.Unlock()
	if p.err != nil {
		return nil, state, p.err
	}
	return p.vulns, []byte("next-state"), nil
}

// digestCall is one recorded NotifyDigest invocation.
type digestCall struct {
	platform string
	chatID   int64
	topicID  int
	entries  []models.DigestEntry
}

type fakeNotifier struct {
	mu            sync.Mutex
	sent          []models.Vulnerability
	sentRelated   [][]models.Ref // parallel to sent, by index
	sentPlatforms []string       // parallel to sent, by index
	err           error          // if set, every call fails with this error
	failFirstN    int            // if set, the first N calls fail, then calls succeed
	calls         int

	sentDigests []digestCall
	digestErr   error // if set, every NotifyDigest call fails with this
	digestCalls int
}

func (n *fakeNotifier) Notify(_ context.Context, platform string, _ int64, _ int, _ models.MatchResult, v models.Vulnerability, related []models.Ref) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.calls++
	if n.err != nil {
		return n.err
	}
	if n.calls <= n.failFirstN {
		return errors.New("transient failure")
	}
	n.sent = append(n.sent, v)
	n.sentRelated = append(n.sentRelated, related)
	n.sentPlatforms = append(n.sentPlatforms, platform)
	return nil
}

func (n *fakeNotifier) NotifyDigest(_ context.Context, platform string, chatID int64, topicID int, entries []models.DigestEntry) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.digestCalls++
	if n.digestErr != nil {
		return n.digestErr
	}
	n.sentDigests = append(n.sentDigests, digestCall{platform: platform, chatID: chatID, topicID: topicID, entries: entries})
	return nil
}

func TestScannerMatchesAndNotifies(t *testing.T) {
	store := newFakeStore()
	store.scopes = []models.Scope{
		{ChatID: 1, TopicID: 0, Keywords: []string{"nginx"}, Sources: map[string]time.Time{"nvd": time.Now()}},
		{ChatID: 2, TopicID: 5, Keywords: []string{"apache"}, Sources: map[string]time.Time{"nvd": time.Now()}},
	}

	provider := &fakeProvider{name: "nvd", vulns: []models.Vulnerability{
		{ID: "CVE-2024-0001", Source: "nvd", CVEID: "CVE-2024-0001", Title: "nginx issue", Description: "buffer overflow"},
	}}
	notifier := &fakeNotifier{}

	registry := newTestRegistry(provider)
	sc := New(store, registry, notifier, time.Hour, nil, nil)

	sc.pollProvider(context.Background(), provider)

	notifier.mu.Lock()
	defer notifier.mu.Unlock()
	if len(notifier.sent) != 1 {
		t.Fatalf("got %d notifications, want 1 (only chat 1 has a matching keyword)", len(notifier.sent))
	}
	if notifier.sent[0].ID != "CVE-2024-0001" {
		t.Errorf("notified vuln ID = %q", notifier.sent[0].ID)
	}
}

// TestNotifyScopePassesPlatformThrough proves the Platform on a
// models.Scope (as populated by storage.Store.ListScopes — see
// models.PlatformForChatID) reaches Notify unchanged, which is what lets a
// future multi-platform Notifier route the call to the right backend.
func TestNotifyScopePassesPlatformThrough(t *testing.T) {
	store := newFakeStore()
	store.scopes = []models.Scope{
		{ChatID: models.IRCChatIDRangeStart, TopicID: 0, Platform: models.PlatformIRC, Keywords: []string{"nginx"}, Sources: map[string]time.Time{"nvd": time.Now()}},
	}

	provider := &fakeProvider{name: "nvd", vulns: []models.Vulnerability{
		{ID: "CVE-2024-0001", Source: "nvd", CVEID: "CVE-2024-0001", Title: "nginx issue", Description: "buffer overflow"},
	}}
	notifier := &fakeNotifier{}
	sc := New(store, newTestRegistry(provider), notifier, time.Hour, nil, nil)

	sc.pollProvider(context.Background(), provider)

	notifier.mu.Lock()
	defer notifier.mu.Unlock()
	if len(notifier.sentPlatforms) != 1 || notifier.sentPlatforms[0] != models.PlatformIRC {
		t.Errorf("sentPlatforms = %v, want [%q]", notifier.sentPlatforms, models.PlatformIRC)
	}
}

func TestScannerAppliesBlockSeverityThreshold(t *testing.T) {
	store := newFakeStore()
	store.scopes = []models.Scope{
		{
			ChatID:  1,
			TopicID: 0,
			// Default set matches "nginx" at any severity; a separate
			// block also matches "nginx" but only at Critical — the
			// point of this test is that the low-severity vuln below
			// still gets through via the default set, and a second,
			// high-severity vuln that ONLY the block's keyword covers
			// (via a different product name) also gets through.
			Keywords: []string{"nginx"},
			Blocks: []models.Block{
				{Name: "critical-only", Keywords: []string{"postgresql"}, MinSeverity: models.SeverityCritical},
			},
			Sources: map[string]time.Time{"nvd": time.Now()},
		},
	}

	provider := &fakeProvider{name: "nvd", vulns: []models.Vulnerability{
		{ID: "CVE-2024-0010", Source: "nvd", CVEID: "CVE-2024-0010", Title: "nginx low severity issue", CVSSScore: 2.0},
		{ID: "CVE-2024-0011", Source: "nvd", CVEID: "CVE-2024-0011", Title: "postgresql issue", CVSSScore: 3.0},
		{ID: "CVE-2024-0012", Source: "nvd", CVEID: "CVE-2024-0012", Title: "postgresql critical issue", CVSSScore: 9.8},
	}}
	notifier := &fakeNotifier{}

	sc := New(store, newTestRegistry(provider), notifier, time.Hour, nil, nil)
	sc.pollProvider(context.Background(), provider)

	notifier.mu.Lock()
	defer notifier.mu.Unlock()
	if len(notifier.sent) != 2 {
		t.Fatalf("got %d notifications, want 2 (the default-set nginx match regardless of severity, and the block match that meets its Critical threshold)", len(notifier.sent))
	}
	gotIDs := map[string]bool{notifier.sent[0].ID: true, notifier.sent[1].ID: true}
	if !gotIDs["CVE-2024-0010"] {
		t.Error("expected the low-severity nginx match via the default (unthresholded) keyword set")
	}
	if !gotIDs["CVE-2024-0012"] {
		t.Error("expected the critical-severity postgresql match via the block")
	}
	if gotIDs["CVE-2024-0011"] {
		t.Error("did not expect the low-severity postgresql match — it only matches the block, whose threshold (Critical) it doesn't meet")
	}
}

func TestScannerDoesNotRenotifySeenVulnerabilities(t *testing.T) {
	store := newFakeStore()
	store.scopes = []models.Scope{
		{ChatID: 1, TopicID: 0, Keywords: []string{"nginx"}, Sources: map[string]time.Time{"nvd": time.Now()}},
	}
	// Seeded under the plain CVE ID: with CVEID set (below), that's exactly
	// what GroupKey() resolves to for this vulnerability.
	store.seen[key(1, 0, "CVE-2024-0001")] = true

	provider := &fakeProvider{name: "nvd", vulns: []models.Vulnerability{
		{ID: "CVE-2024-0001", Source: "nvd", CVEID: "CVE-2024-0001", Title: "nginx issue"},
	}}
	notifier := &fakeNotifier{}

	sc := New(store, newTestRegistry(provider), notifier, time.Hour, nil, nil)
	sc.pollProvider(context.Background(), provider)

	if len(notifier.sent) != 0 {
		t.Errorf("got %d notifications, want 0 for an already-seen vulnerability", len(notifier.sent))
	}
}

func TestScannerSkipsScopesWithoutMatchingSource(t *testing.T) {
	store := newFakeStore()
	store.scopes = []models.Scope{
		{ChatID: 1, TopicID: 0, Keywords: []string{"nginx"}, Sources: map[string]time.Time{"fstec": time.Now()}},
	}
	provider := &fakeProvider{name: "nvd", vulns: []models.Vulnerability{{ID: "CVE-2024-0001", Source: "nvd", CVEID: "CVE-2024-0001", Title: "nginx issue"}}}
	notifier := &fakeNotifier{}

	sc := New(store, newTestRegistry(provider), notifier, time.Hour, nil, nil)
	sc.pollProvider(context.Background(), provider)

	if len(notifier.sent) != 0 {
		t.Errorf("got %d notifications, want 0 when the scope has not enabled this source", len(notifier.sent))
	}
}

func TestScannerDoesNotMarkSeenOnNotifyFailure(t *testing.T) {
	store := newFakeStore()
	store.scopes = []models.Scope{
		{ChatID: 1, TopicID: 0, Keywords: []string{"nginx"}, Sources: map[string]time.Time{"nvd": time.Now()}},
	}
	provider := &fakeProvider{name: "nvd", vulns: []models.Vulnerability{{ID: "CVE-2024-0001", Source: "nvd", CVEID: "CVE-2024-0001", Title: "nginx issue"}}}
	notifier := &fakeNotifier{err: errors.New("telegram is down")}

	sc := New(store, newTestRegistry(provider), notifier, time.Hour, nil, nil)
	sc.notifyRetryDelay = time.Millisecond // keep the retry backoff out of test runtime
	sc.pollProvider(context.Background(), provider)

	seen, _ := store.IsSeen(context.Background(), 1, 0, "CVE-2024-0001")
	if seen {
		t.Error("should not mark seen when notification delivery failed")
	}
	if notifier.calls != notifyMaxAttempts {
		t.Errorf("notifier was called %d times, want %d (all retries exhausted)", notifier.calls, notifyMaxAttempts)
	}
}

func TestNotifyWithRetrySucceedsAfterTransientFailure(t *testing.T) {
	store := newFakeStore()
	store.scopes = []models.Scope{
		{ChatID: 1, TopicID: 0, Keywords: []string{"nginx"}, Sources: map[string]time.Time{"nvd": time.Now()}},
	}
	provider := &fakeProvider{name: "nvd", vulns: []models.Vulnerability{{ID: "CVE-2024-0001", Source: "nvd", CVEID: "CVE-2024-0001", Title: "nginx issue"}}}
	notifier := &fakeNotifier{failFirstN: 1} // fails once, then succeeds

	sc := New(store, newTestRegistry(provider), notifier, time.Hour, nil, nil)
	sc.notifyRetryDelay = time.Millisecond
	sc.pollProvider(context.Background(), provider)

	seen, _ := store.IsSeen(context.Background(), 1, 0, "CVE-2024-0001")
	if !seen {
		t.Error("should mark seen once a retry succeeds")
	}
	if len(notifier.sent) != 1 {
		t.Errorf("got %d notifications, want 1", len(notifier.sent))
	}
}

// TestScannerDoesNotFloodNewlyEnabledSource guards against a real bug: a
// source like FSTEC BDU re-fetches its entire historical dataset on every
// poll (see internal/sources/fstec), so a scope that just enabled it would
// otherwise have every matching historical record blasted at it as if it
// were "new". The scanner must instead treat anything last changed before
// the source was enabled for that scope as backlog, not an alert.
func TestScannerDoesNotFloodNewlyEnabledSource(t *testing.T) {
	store := newFakeStore()
	enabledAt := time.Date(2024, 6, 1, 0, 0, 0, 0, time.UTC)
	store.scopes = []models.Scope{
		{ChatID: 1, TopicID: 0, Keywords: []string{"nginx"}, Sources: map[string]time.Time{"fstec": enabledAt}},
	}

	provider := &fakeProvider{name: "fstec", vulns: []models.Vulnerability{
		{ID: "BDU:2020-00001", Source: "fstec", Title: "old nginx issue", Modified: enabledAt.Add(-365 * 24 * time.Hour)},
		{ID: "BDU:2024-99999", Source: "fstec", Title: "fresh nginx issue", Modified: enabledAt.Add(24 * time.Hour)},
	}}
	notifier := &fakeNotifier{}

	sc := New(store, newTestRegistry(provider), notifier, time.Hour, nil, nil)
	sc.pollProvider(context.Background(), provider)

	if len(notifier.sent) != 1 {
		t.Fatalf("got %d notifications, want 1 (only the post-subscription vuln)", len(notifier.sent))
	}
	if notifier.sent[0].ID != "BDU:2024-99999" {
		t.Errorf("notified vuln = %q, want the fresh one, not the historical backlog", notifier.sent[0].ID)
	}

	// The old one should still be marked seen so it isn't reconsidered
	// forever, just never notified. Neither vuln sets CVEID, so GroupKey
	// falls back to "source:id".
	seen, _ := store.IsSeen(context.Background(), 1, 0, "fstec:BDU:2020-00001")
	if !seen {
		t.Error("pre-subscription vuln should be marked seen even though it wasn't notified")
	}
}

// TestScannerDeduplicatesAcrossSourcesByGroupKey proves the cross-source
// grouping/deduplication behavior: when two different sources (nvd and
// fstec, both enabled for the same scope) report the same underlying CVE,
// the scope is notified only once — not once per source — and that single
// notification lists the other source as a cross-reference.
func TestScannerDeduplicatesAcrossSourcesByGroupKey(t *testing.T) {
	store := newFakeStore()
	store.scopes = []models.Scope{
		{
			ChatID:   1,
			TopicID:  0,
			Keywords: []string{"nginx"},
			Sources:  map[string]time.Time{"nvd": time.Now(), "fstec": time.Now()},
		},
	}

	nvdProvider := &fakeProvider{name: "nvd", vulns: []models.Vulnerability{
		{ID: "CVE-2024-0001", Source: "nvd", CVEID: "CVE-2024-0001", Title: "nginx issue", URL: "https://nvd.nist.gov/vuln/detail/CVE-2024-0001"},
	}}
	fstecProvider := &fakeProvider{name: "fstec", vulns: []models.Vulnerability{
		{ID: "BDU:2024-00099", Source: "fstec", CVEID: "CVE-2024-0001", Title: "уязвимость nginx", URL: "https://bdu.fstec.ru/vul/2024-00099"},
	}}
	notifier := &fakeNotifier{}

	registry := sources.NewRegistry(nvdProvider, fstecProvider)
	sc := New(store, registry, notifier, time.Hour, nil, nil)

	// NVD reports the CVE first.
	sc.pollProvider(context.Background(), nvdProvider)
	if len(notifier.sent) != 1 {
		t.Fatalf("after NVD poll: got %d notifications, want 1", len(notifier.sent))
	}
	if len(notifier.sentRelated[0]) != 1 || notifier.sentRelated[0][0].Source != "nvd" {
		t.Errorf("after NVD poll: related sources = %v, want just [nvd] (fstec hasn't reported yet)", notifier.sentRelated[0])
	}

	// FSTEC later reports the same CVE via cross-reference. The scope
	// must NOT be notified a second time.
	sc.pollProvider(context.Background(), fstecProvider)
	if len(notifier.sent) != 1 {
		t.Fatalf("after FSTEC poll: got %d total notifications, want still 1 (deduplicated by shared CVE ID)", len(notifier.sent))
	}

	// But the aggregate now knows about both sources, for whenever the
	// next notification involving this group does go out.
	refs, err := store.ListVulnerabilitySources(context.Background(), "CVE-2024-0001")
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 2 {
		t.Fatalf("got %d cross-referenced sources for CVE-2024-0001, want 2 (nvd and fstec)", len(refs))
	}
}

// TestScannerNotifiesNewEntryOnSubsequentFullRedownload directly exercises
// the concern that matters most for a source like FSTEC BDU, which has no
// incremental API and re-downloads its entire archive on every poll (see
// internal/sources/fstec): does a vulnerability that's genuinely new in a
// later archive snapshot actually get noticed and delivered, rather than
// the "full redownload" nature causing it to be missed or the old entries
// to be re-sent? It simulates two successive polls of a full-snapshot
// provider — the first with one already-known record, the second with that
// same record plus a newly-added one — and checks that only the new one is
// notified on the second poll.
func TestScannerNotifiesNewEntryOnSubsequentFullRedownload(t *testing.T) {
	store := newFakeStore()
	enabledAt := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	store.scopes = []models.Scope{
		{ChatID: 1, TopicID: 0, Keywords: []string{"nginx"}, Sources: map[string]time.Time{"fstec": enabledAt}},
	}

	existing := models.Vulnerability{
		ID: "BDU:2024-00001", Source: "fstec", Title: "existing nginx issue",
		Modified: enabledAt.Add(24 * time.Hour),
	}
	provider := &fakeProvider{name: "fstec", vulns: []models.Vulnerability{existing}}
	notifier := &fakeNotifier{}

	sc := New(store, newTestRegistry(provider), notifier, time.Hour, nil, nil)

	// "Day 1": the archive has just the one, already-known entry.
	sc.pollProvider(context.Background(), provider)
	if len(notifier.sent) != 1 {
		t.Fatalf("after day 1: got %d notifications, want 1", len(notifier.sent))
	}

	// "Day 2": FSTEC's archive is redownloaded in full again, now
	// containing that same entry (unchanged) plus one genuinely new one.
	newEntry := models.Vulnerability{
		ID: "BDU:2024-00002", Source: "fstec", Title: "brand new nginx issue",
		Modified: enabledAt.Add(48 * time.Hour),
	}
	provider.vulns = []models.Vulnerability{existing, newEntry}

	sc.pollProvider(context.Background(), provider)

	if len(notifier.sent) != 2 {
		t.Fatalf("after day 2: got %d total notifications, want 2 (the new entry, on top of day 1's)", len(notifier.sent))
	}
	if notifier.sent[1].ID != "BDU:2024-00002" {
		t.Errorf("day 2's notification = %q, want the newly-added entry, not a re-send of the existing one", notifier.sent[1].ID)
	}
}

// TestScannerQueuesDigestTierInsteadOfNotifying is the core digest-tier
// behavior: a vulnerability below the scope's instant threshold but at or
// above its digest one must be queued (see fakeStore.QueueDigest), marked
// seen (so a later poll doesn't re-consider it), and NOT delivered via
// Notify.
func TestScannerQueuesDigestTierInsteadOfNotifying(t *testing.T) {
	store := newFakeStore()
	store.scopes = []models.Scope{
		{
			ChatID: 1, TopicID: 0,
			Keywords:          []string{"nginx"},
			MinSeverity:       models.SeverityHigh,
			DigestEnabled:     true,
			DigestMinSeverity: models.SeverityLow,
			Sources:           map[string]time.Time{"nvd": time.Now()},
		},
	}
	provider := &fakeProvider{name: "nvd", vulns: []models.Vulnerability{
		{ID: "CVE-2024-0001", Source: "nvd", CVEID: "CVE-2024-0001", Title: "nginx issue", Description: "buffer overflow", CVSSScore: 5.0},
	}}
	notifier := &fakeNotifier{}
	sc := New(store, newTestRegistry(provider), notifier, time.Hour, nil, nil)

	sc.pollProvider(context.Background(), provider)

	if len(notifier.sent) != 0 {
		t.Errorf("got %d instant notifications, want 0 — this vuln should be queued for digest, not sent instantly", len(notifier.sent))
	}
	queued := store.digestQueue[models.ScopeKey{ChatID: 1, TopicID: 0}]
	if len(queued) != 1 || queued[0].GroupKey != "CVE-2024-0001" {
		t.Fatalf("digest queue = %+v, want exactly [CVE-2024-0001]", queued)
	}
	if queued[0].Keyword != "nginx" {
		t.Errorf("queued entry keyword = %q, want %q", queued[0].Keyword, "nginx")
	}
	if !store.seen[key(1, 0, "CVE-2024-0001")] {
		t.Error("expected the queued vuln to be marked seen so it isn't re-considered every poll")
	}
}

// TestScannerDropsBelowDigestThresholdWhenDigestDisabled guards the same
// no-silent-behavior-change property storage/models already guard: a scope
// that hasn't enabled digest must still just drop anything below its
// instant threshold, exactly like before digest tiers existed.
func TestScannerDropsBelowDigestThresholdWhenDigestDisabled(t *testing.T) {
	store := newFakeStore()
	store.scopes = []models.Scope{
		{
			ChatID: 1, TopicID: 0,
			Keywords:    []string{"nginx"},
			MinSeverity: models.SeverityHigh,
			// DigestEnabled left false.
			Sources: map[string]time.Time{"nvd": time.Now()},
		},
	}
	provider := &fakeProvider{name: "nvd", vulns: []models.Vulnerability{
		{ID: "CVE-2024-0001", Source: "nvd", CVEID: "CVE-2024-0001", Title: "nginx issue", CVSSScore: 5.0},
	}}
	notifier := &fakeNotifier{}
	sc := New(store, newTestRegistry(provider), notifier, time.Hour, nil, nil)

	sc.pollProvider(context.Background(), provider)

	if len(notifier.sent) != 0 {
		t.Errorf("got %d instant notifications, want 0", len(notifier.sent))
	}
	if len(store.digestQueue[models.ScopeKey{ChatID: 1, TopicID: 0}]) != 0 {
		t.Error("expected nothing queued for digest — digest isn't enabled for this scope")
	}
}

func TestSendDueDigestsSendsAndClearsQueue(t *testing.T) {
	store := newFakeStore()
	store.digestQueue[models.ScopeKey{ChatID: 1, TopicID: 0}] = []models.DigestEntry{
		{GroupKey: "CVE-2024-0001", Title: "nginx issue", Keyword: "nginx"},
		{GroupKey: "CVE-2024-0002", Title: "postgresql issue", Keyword: "postgresql"},
	}
	notifier := &fakeNotifier{}
	sc := New(store, newTestRegistry(&fakeProvider{name: "nvd"}), notifier, time.Hour, nil, nil)

	sc.sendDueDigests(context.Background())

	if notifier.digestCalls != 1 {
		t.Fatalf("NotifyDigest called %d times, want 1", notifier.digestCalls)
	}
	sent := notifier.sentDigests[0]
	if sent.chatID != 1 || sent.topicID != 0 || len(sent.entries) != 2 {
		t.Errorf("NotifyDigest called with %+v, want chat 1/topic 0 and 2 entries", sent)
	}
	if store.clearDigestCalls != 1 {
		t.Errorf("ClearDigestQueue called %d times, want 1", store.clearDigestCalls)
	}
	if len(store.digestQueue[models.ScopeKey{ChatID: 1, TopicID: 0}]) != 0 {
		t.Error("expected the digest queue to be empty after a successful send")
	}
}

// TestSendDueDigestsPassesPlatformThrough is NotifyDigest's counterpart to
// TestNotifyScopePassesPlatformThrough: ListDigestScopes derives Platform
// from ChatID the same way ListScopes does (see models.PlatformForChatID),
// and sendDueDigests must thread it through to NotifyDigest unchanged.
func TestSendDueDigestsPassesPlatformThrough(t *testing.T) {
	store := newFakeStore()
	store.digestQueue[models.ScopeKey{ChatID: models.MattermostChatIDRangeStart, TopicID: 0}] = []models.DigestEntry{
		{GroupKey: "CVE-2024-0001", Title: "nginx issue", Keyword: "nginx"},
	}
	notifier := &fakeNotifier{}
	sc := New(store, newTestRegistry(&fakeProvider{name: "nvd"}), notifier, time.Hour, nil, nil)

	sc.sendDueDigests(context.Background())

	if notifier.digestCalls != 1 {
		t.Fatalf("NotifyDigest called %d times, want 1", notifier.digestCalls)
	}
	if got := notifier.sentDigests[0].platform; got != models.PlatformMattermost {
		t.Errorf("NotifyDigest called with platform %q, want %q", got, models.PlatformMattermost)
	}
}

// concurrentQueueingNotifier simulates the real race sendDueDigests must
// survive: the scanner's poll loop runs as an independent goroutine and can
// queue a new digest item for the same scope at any time, including while a
// digest send for that scope is in flight. Queuing a second item as a side
// effect of NotifyDigest itself stands in for that concurrent write landing
// in the window between sendDueDigests' ListDigestQueue read and its
// ClearDigestQueueItems call.
type concurrentQueueingNotifier struct {
	store          *fakeStore
	concurrentItem models.DigestEntry
}

func (n *concurrentQueueingNotifier) Notify(context.Context, string, int64, int, models.MatchResult, models.Vulnerability, []models.Ref) error {
	return nil
}

func (n *concurrentQueueingNotifier) NotifyDigest(ctx context.Context, _ string, chatID int64, topicID int, _ []models.DigestEntry) error {
	return n.store.QueueDigest(ctx, chatID, topicID, n.concurrentItem.GroupKey, n.concurrentItem.Block, n.concurrentItem.Keyword)
}

// TestSendDueDigestsDoesNotDropConcurrentlyQueuedItem is the regression
// test for the TOCTOU race ClearDigestQueueItems was introduced to close:
// a vulnerability queued by the scanner's poll loop between
// sendDueDigests reading the queue and clearing it must survive — it was
// never part of the digest that was actually sent, so deleting it (the old
// blanket-clear-the-whole-scope behavior) would silently and permanently
// lose it, since QueueDigest's caller already marks a vulnerability seen
// before it can ever be reconsidered.
func TestSendDueDigestsDoesNotDropConcurrentlyQueuedItem(t *testing.T) {
	store := newFakeStore()
	store.digestQueue[models.ScopeKey{ChatID: 1, TopicID: 0}] = []models.DigestEntry{
		{GroupKey: "CVE-2024-0001", Keyword: "nginx"},
	}
	notifier := &concurrentQueueingNotifier{store: store, concurrentItem: models.DigestEntry{GroupKey: "CVE-2024-0002", Keyword: "postgresql"}}
	sc := New(store, newTestRegistry(&fakeProvider{name: "nvd"}), notifier, time.Hour, nil, nil)

	sc.sendDueDigests(context.Background())

	remaining := store.digestQueue[models.ScopeKey{ChatID: 1, TopicID: 0}]
	if len(remaining) != 1 || remaining[0].GroupKey != "CVE-2024-0002" {
		t.Fatalf("digest queue after send = %+v, want only the concurrently-queued CVE-2024-0002 to remain — CVE-2024-0001 was actually sent and should be cleared, but CVE-2024-0002 was queued during the send and must not be", remaining)
	}
}

func TestSendDueDigestsSkipsScopesWithNothingQueued(t *testing.T) {
	store := newFakeStore()
	notifier := &fakeNotifier{}
	sc := New(store, newTestRegistry(&fakeProvider{name: "nvd"}), notifier, time.Hour, nil, nil)

	sc.sendDueDigests(context.Background())

	if notifier.digestCalls != 0 {
		t.Errorf("NotifyDigest called %d times, want 0 — nothing is queued anywhere", notifier.digestCalls)
	}
}

// TestSendDueDigestsKeepsQueueOnSendFailure ensures a failed digest send
// doesn't lose the queued items — they must stay queued for the next
// RunDigest tick to retry, the same "don't mark done until actually
// delivered" principle as notifyWithRetry's instant path.
func TestSendDueDigestsKeepsQueueOnSendFailure(t *testing.T) {
	store := newFakeStore()
	store.digestQueue[models.ScopeKey{ChatID: 1, TopicID: 0}] = []models.DigestEntry{
		{GroupKey: "CVE-2024-0001", Title: "nginx issue"},
	}
	notifier := &fakeNotifier{digestErr: errors.New("telegram is down")}
	sc := New(store, newTestRegistry(&fakeProvider{name: "nvd"}), notifier, time.Hour, nil, nil)

	sc.sendDueDigests(context.Background())

	if store.clearDigestCalls != 0 {
		t.Error("ClearDigestQueue should not be called when NotifyDigest fails")
	}
	if len(store.digestQueue[models.ScopeKey{ChatID: 1, TopicID: 0}]) != 1 {
		t.Error("expected the digest queue to still hold its item after a failed send")
	}
}

// TestSendDueDigestsOneScopeFailureDoesNotBlockAnother ensures scopes are
// independent: one scope's digest failing to send must not prevent another
// scope's digest (due in the same pass) from going out.
func TestSendDueDigestsOneScopeFailureDoesNotBlockAnother(t *testing.T) {
	store := newFakeStore()
	store.digestQueue[models.ScopeKey{ChatID: 1, TopicID: 0}] = []models.DigestEntry{{GroupKey: "CVE-2024-0001"}}
	store.digestQueue[models.ScopeKey{ChatID: 2, TopicID: 0}] = []models.DigestEntry{{GroupKey: "CVE-2024-0002"}}

	notifier := &countingFailFirstDigestNotifier{failChatID: 1}
	sc := New(store, newTestRegistry(&fakeProvider{name: "nvd"}), notifier, time.Hour, nil, nil)

	sc.sendDueDigests(context.Background())

	if len(store.digestQueue[models.ScopeKey{ChatID: 1, TopicID: 0}]) != 1 {
		t.Error("chat 1's queue should remain after its send failed")
	}
	if len(store.digestQueue[models.ScopeKey{ChatID: 2, TopicID: 0}]) != 0 {
		t.Error("chat 2's queue should be cleared — its send succeeded and must not be blocked by chat 1's failure")
	}
}

// countingFailFirstDigestNotifier fails NotifyDigest only for one specific
// chat ID, succeeding for every other — used to verify per-scope isolation
// in sendDueDigests without needing fakeNotifier's simpler all-or-nothing
// error field.
type countingFailFirstDigestNotifier struct {
	failChatID int64
}

func (n *countingFailFirstDigestNotifier) Notify(context.Context, string, int64, int, models.MatchResult, models.Vulnerability, []models.Ref) error {
	return nil
}

func (n *countingFailFirstDigestNotifier) NotifyDigest(_ context.Context, _ string, chatID int64, _ int, _ []models.DigestEntry) error {
	if chatID == n.failChatID {
		return errors.New("telegram is down")
	}
	return nil
}

// TestRunDigestSendsImmediatelyOnStartup guards the fix mirroring Run and
// runHousekeeping's "don't make a backlog wait for the first tick" shape: a
// digest already queued when the bot starts must go out right away, not
// sit for up to a full digest interval (24h by default) before RunDigest's
// ticker ever fires.
func TestRunDigestSendsImmediatelyOnStartup(t *testing.T) {
	store := newFakeStore()
	store.digestQueue[models.ScopeKey{ChatID: 1, TopicID: 0}] = []models.DigestEntry{
		{GroupKey: "CVE-2024-0001", Keyword: "nginx"},
	}
	notifier := &fakeNotifier{}
	sc := New(store, newTestRegistry(&fakeProvider{name: "nvd"}), notifier, time.Hour, nil, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	done := make(chan struct{})
	go func() {
		sc.RunDigest(ctx, time.Hour)
		close(done)
	}()
	<-done

	if notifier.digestCalls != 1 {
		t.Errorf("NotifyDigest called %d times during a 200ms run against a 1-hour digest interval, want 1 — RunDigest should send immediately on startup rather than waiting for its first ticker tick", notifier.digestCalls)
	}
}

func TestPollDueRespectsProviderInterval(t *testing.T) {
	store := newFakeStore()
	provider := &fakeProvider{name: "fstec"}
	notifier := &fakeNotifier{}

	sc := New(store, newTestRegistry(provider), notifier, time.Minute, map[string]time.Duration{"fstec": time.Hour}, nil)

	sc.pollDue(context.Background()) // first run: always due
	sc.pollDue(context.Background()) // second run: not due yet, interval not elapsed

	if provider.calls != 1 {
		t.Errorf("provider was called %d times, want 1 (second poll should be skipped)", provider.calls)
	}
}
