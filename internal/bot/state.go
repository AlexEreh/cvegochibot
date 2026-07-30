package bot

import "time"

// pendingTTL bounds how long a pending action (e.g. "waiting for the user to
// type keywords to add") stays active before it is treated as abandoned.
const pendingTTL = 5 * time.Minute

// pendingKey identifies whose next plain-text message should be captured as
// keyword input, scoped to a single user acting within a single chat/topic —
// so one admin starting the "add keyword" flow can't have another admin's
// unrelated message consumed by it.
//
// There is currently only one kind of pending action ("add keywords"), so
// Bot.pending just maps a key to its expiry time; if a second kind is ever
// needed, promote the value to a small struct then.
type pendingKey struct {
	chatID  int64
	topicID int
	userID  int64
}

// setPending records that the next plain-text message from key should be
// captured as keyword input.
func (b *Bot) setPending(key pendingKey) {
	b.pendingMu.Lock()
	defer b.pendingMu.Unlock()
	b.pending[key] = time.Now().Add(pendingTTL)
}

// takePending reports whether key has a pending, unexpired "add keywords"
// action, consuming it either way (a lookup always clears the entry, so a
// stale or expired one can't linger).
func (b *Bot) takePending(key pendingKey) bool {
	b.pendingMu.Lock()
	defer b.pendingMu.Unlock()
	expiresAt, ok := b.pending[key]
	if !ok {
		return false
	}
	delete(b.pending, key)
	return time.Now().Before(expiresAt)
}

// clearPending drops any pending action for key without returning it. Used
// when the user navigates away from a prompt via the menu instead of
// answering it, so a later unrelated message isn't mistaken for that input.
func (b *Bot) clearPending(key pendingKey) {
	b.pendingMu.Lock()
	defer b.pendingMu.Unlock()
	delete(b.pending, key)
}
