package bot

import (
	"testing"
	"time"
)

func TestPendingSetAndTake(t *testing.T) {
	b := &Bot{pending: make(map[pendingKey]pendingState)}
	key := pendingKey{chatID: 1, topicID: 0, userID: 42}

	if _, ok := b.takePending(key); ok {
		t.Fatal("expected no pending action before setPending")
	}

	b.setPending(key, pendingAddKeyword)

	state, ok := b.takePending(key)
	if !ok {
		t.Fatal("expected pending action after setPending")
	}
	if state.kind != pendingAddKeyword {
		t.Errorf("kind = %v, want pendingAddKeyword", state.kind)
	}

	// takePending consumes the entry; a second call finds nothing.
	if _, ok := b.takePending(key); ok {
		t.Error("takePending should consume the pending action")
	}
}

func TestPendingTracksKind(t *testing.T) {
	b := &Bot{pending: make(map[pendingKey]pendingState)}
	key := pendingKey{chatID: 1, topicID: 0, userID: 1}

	b.setPending(key, pendingThreatModelDescription)

	state, ok := b.takePending(key)
	if !ok || state.kind != pendingThreatModelDescription {
		t.Errorf("takePending() = (%v, %v), want (pendingThreatModelDescription, true)", state.kind, ok)
	}
}

func TestPendingBlockKeywordCarriesBlockIndex(t *testing.T) {
	b := &Bot{pending: make(map[pendingKey]pendingState)}
	key := pendingKey{chatID: 1, topicID: 0, userID: 1}

	b.setPendingBlockKeyword(key, 3)

	state, ok := b.takePending(key)
	if !ok || state.kind != pendingBlockKeyword {
		t.Fatalf("takePending() = (%v, %v), want (pendingBlockKeyword, true)", state.kind, ok)
	}
	if state.blockIndex != 3 {
		t.Errorf("blockIndex = %d, want 3", state.blockIndex)
	}
}

func TestPendingIsScopedByKey(t *testing.T) {
	b := &Bot{pending: make(map[pendingKey]pendingState)}
	b.setPending(pendingKey{chatID: 1, topicID: 0, userID: 1}, pendingAddKeyword)

	if _, ok := b.takePending(pendingKey{chatID: 1, topicID: 0, userID: 2}); ok {
		t.Error("a different user's pending lookup should not see another user's pending action")
	}
	if _, ok := b.takePending(pendingKey{chatID: 1, topicID: 5, userID: 1}); ok {
		t.Error("a different topic's pending lookup should not see another topic's pending action")
	}
}

func TestClearPending(t *testing.T) {
	b := &Bot{pending: make(map[pendingKey]pendingState)}
	key := pendingKey{chatID: 1, topicID: 0, userID: 1}
	b.setPending(key, pendingAddKeyword)

	b.clearPending(key)

	if _, ok := b.takePending(key); ok {
		t.Error("expected no pending action after clearPending")
	}
}

func TestPendingExpires(t *testing.T) {
	b := &Bot{pending: make(map[pendingKey]pendingState)}
	key := pendingKey{chatID: 1, topicID: 0, userID: 1}

	b.pendingMu.Lock()
	b.pending[key] = pendingState{kind: pendingAddKeyword, expiresAt: time.Now().Add(-time.Minute)}
	b.pendingMu.Unlock()

	if _, ok := b.takePending(key); ok {
		t.Error("expired pending action should not be returned")
	}
}
