package bot

import "time"

// pendingTTL bounds how long a pending action (e.g. "waiting for the user to
// type keywords to add") stays active before it is treated as abandoned.
const pendingTTL = 5 * time.Minute

// pendingKey identifies whose next plain-text message should be captured as
// input for some pending action, scoped to a single user acting within a
// single chat/topic — so one admin starting a flow can't have another
// admin's unrelated message consumed by it.
type pendingKey struct {
	chatID  int64
	topicID int
	userID  int64
}

// pendingKind identifies which flow a pending plain-text message answers,
// so handlePendingText can dispatch to the right handler.
type pendingKind int

const (
	pendingAddKeyword pendingKind = iota
	pendingThreatModelDescription
	pendingNewBlockName
	// pendingBlockKeyword captures text to add as a keyword/phrase to an
	// existing block — see pendingState.blockIndex for which one.
	pendingBlockKeyword
	// pendingBlacklistAdd captures text to add as blacklist terms for the
	// scope — see handlePendingBlacklistAdd.
	pendingBlacklistAdd
	// pendingBlockBlacklistAdd captures text to add as blacklist terms for
	// an existing block — see pendingState.blockIndex for which one.
	pendingBlockBlacklistAdd
	// pendingImportSettings captures an uploaded document (not text) as a
	// /export-format JSON file to apply via /import — see
	// handlePendingImportSettings.
	pendingImportSettings
)

// pendingState is what Bot.pending maps a key to.
type pendingState struct {
	kind      pendingKind
	expiresAt time.Time
	// blockIndex identifies the target block by its position in that
	// scope's ListBlocks result at the time the prompt was shown — same
	// eventual-consistency tradeoff as keyword deletion by index
	// elsewhere in this package. Only meaningful when kind ==
	// pendingBlockKeyword or pendingBlockBlacklistAdd.
	blockIndex int
}

// setPending records that the next plain-text message from key should be
// captured as input for kind.
func (b *Bot) setPending(key pendingKey, kind pendingKind) {
	b.setPendingState(key, pendingState{kind: kind})
}

// setPendingBlockKeyword records that the next plain-text message from key
// should be added as a keyword/phrase to the blockIndex'th block.
func (b *Bot) setPendingBlockKeyword(key pendingKey, blockIndex int) {
	b.setPendingState(key, pendingState{kind: pendingBlockKeyword, blockIndex: blockIndex})
}

// setPendingBlockBlacklistAdd records that the next plain-text message from
// key should be added as blacklist terms to the blockIndex'th block.
func (b *Bot) setPendingBlockBlacklistAdd(key pendingKey, blockIndex int) {
	b.setPendingState(key, pendingState{kind: pendingBlockBlacklistAdd, blockIndex: blockIndex})
}

func (b *Bot) setPendingState(key pendingKey, state pendingState) {
	b.pendingMu.Lock()
	defer b.pendingMu.Unlock()
	state.expiresAt = time.Now().Add(pendingTTL)
	b.pending[key] = state
}

// takePending reports key's pending, unexpired state (if any), consuming it
// either way (a lookup always clears the entry, so a stale or expired one
// can't linger).
func (b *Bot) takePending(key pendingKey) (pendingState, bool) {
	b.pendingMu.Lock()
	defer b.pendingMu.Unlock()
	state, ok := b.pending[key]
	if !ok {
		return pendingState{}, false
	}
	delete(b.pending, key)
	if time.Now().After(state.expiresAt) {
		return pendingState{}, false
	}
	return state, true
}

// clearPending drops any pending action for key without returning it. Used
// when the user navigates away from a prompt via the menu instead of
// answering it, so a later unrelated message isn't mistaken for that input.
func (b *Bot) clearPending(key pendingKey) {
	b.pendingMu.Lock()
	defer b.pendingMu.Unlock()
	delete(b.pending, key)
}
