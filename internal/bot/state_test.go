package bot

import (
	"testing"
	"time"
)

func TestPendingSetAndTake(t *testing.T) {
	b := &Bot{pending: make(map[pendingKey]time.Time)}
	key := pendingKey{chatID: 1, topicID: 0, userID: 42}

	if b.takePending(key) {
		t.Fatal("expected no pending action before setPending")
	}

	b.setPending(key)

	if !b.takePending(key) {
		t.Fatal("expected pending action after setPending")
	}

	// takePending consumes the entry; a second call finds nothing.
	if b.takePending(key) {
		t.Error("takePending should consume the pending action")
	}
}

func TestPendingIsScopedByKey(t *testing.T) {
	b := &Bot{pending: make(map[pendingKey]time.Time)}
	b.setPending(pendingKey{chatID: 1, topicID: 0, userID: 1})

	if b.takePending(pendingKey{chatID: 1, topicID: 0, userID: 2}) {
		t.Error("a different user's pending lookup should not see another user's pending action")
	}
	if b.takePending(pendingKey{chatID: 1, topicID: 5, userID: 1}) {
		t.Error("a different topic's pending lookup should not see another topic's pending action")
	}
}

func TestClearPending(t *testing.T) {
	b := &Bot{pending: make(map[pendingKey]time.Time)}
	key := pendingKey{chatID: 1, topicID: 0, userID: 1}
	b.setPending(key)

	b.clearPending(key)

	if b.takePending(key) {
		t.Error("expected no pending action after clearPending")
	}
}

func TestPendingExpires(t *testing.T) {
	b := &Bot{pending: make(map[pendingKey]time.Time)}
	key := pendingKey{chatID: 1, topicID: 0, userID: 1}

	b.pendingMu.Lock()
	b.pending[key] = time.Now().Add(-time.Minute)
	b.pendingMu.Unlock()

	if b.takePending(key) {
		t.Error("expired pending action should not be returned")
	}
}
