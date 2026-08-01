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
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		seen:        make(map[string]bool),
		state:       make(map[string][]byte),
		lastRun:     make(map[string]time.Time),
		ran:         make(map[string]bool),
		vulnSources: make(map[string][]models.Ref),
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

type fakeNotifier struct {
	mu          sync.Mutex
	sent        []models.Vulnerability
	sentRelated [][]models.Ref // parallel to sent, by index
	err         error          // if set, every call fails with this error
	failFirstN  int            // if set, the first N calls fail, then calls succeed
	calls       int
}

func (n *fakeNotifier) Notify(_ context.Context, _ int64, _ int, _ models.MatchResult, v models.Vulnerability, related []models.Ref) error {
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
