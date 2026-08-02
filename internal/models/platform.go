package models

// Platform identifies which chat backend a Scope's ChatID belongs to. This
// package (and internal/storage, internal/scanner) stay platform-neutral in
// every other respect — no telego import, no Telegram-specific naming
// anywhere else — this file is the one place that needs to actually know
// multiple platforms exist, purely to disambiguate a bare ChatID.
const (
	PlatformTelegram   = "telegram"
	PlatformIRC        = "irc"
	PlatformMattermost = "mattermost"
	PlatformCLI        = "cli"
)

// ChatIDRangeWidth is the width of the synthetic ChatID band reserved for
// each non-Telegram platform below.
//
// Telegram's own chat/user IDs are used directly, unmodified — they are
// documented to fit within 52 significant bits (in magnitude, positive or
// negative), i.e. well under 4.5e15. Every other platform's frontend mints
// its ChatIDs from its own disjoint band starting at 1e17 (100_000x
// Telegram's real ceiling), via storage.Store.GetOrCreateChannelIdentity —
// the only place outside this file allowed to mint IDs from within these
// ranges. This makes a bare int64 ChatID comparison enough to tell
// platforms apart with zero risk of collision, without needing a
// "platform" column (or any other schema change) on any of the existing
// chat-scoped tables: chat_id alone stays the sole, globally-unique key it
// already was.
//
// This width, and every *ChatIDRangeStart below, is a wire-format-like
// constant, not a tunable: PlatformForChatID re-derives a ChatID's platform
// from these values on every call rather than reading a stored fact (see
// models.Scope.Platform's doc comment), so changing any of them after a
// real non-Telegram ChatID has ever been minted (storage.platform_channels
// has any row) would silently reclassify that already-minted ID under the
// new boundaries — likely as models.PlatformTelegram, since that's
// PlatformForChatID's fallback for anything outside every recognized band.
// Once shipped with any real non-Telegram data, treat these as frozen;
// widening a range or adding a platform is safe only by appending a new,
// still-disjoint band, never by moving an existing one.
const ChatIDRangeWidth = 100_000_000_000_000_000 // 1e17

// Reserved synthetic ChatID range starts, one per non-Telegram platform —
// see ChatIDRangeWidth and PlatformForChatID.
const (
	IRCChatIDRangeStart        = 1 * ChatIDRangeWidth
	MattermostChatIDRangeStart = 2 * ChatIDRangeWidth
	CLIChatIDRangeStart        = 3 * ChatIDRangeWidth
)

// platformRanges lists every non-Telegram platform's reserved band, in a
// fixed order so PlatformForChatID's result doesn't depend on map
// iteration order.
var platformRanges = []struct {
	platform string
	start    int64
}{
	{PlatformIRC, IRCChatIDRangeStart},
	{PlatformMattermost, MattermostChatIDRangeStart},
	{PlatformCLI, CLIChatIDRangeStart},
}

// PlatformForChatID reports which platform chatID belongs to, purely from
// its numeric value — no database lookup involved. Any ChatID outside every
// reserved non-Telegram band is a real Telegram chat ID, by construction
// (see ChatIDRangeWidth).
func PlatformForChatID(chatID int64) string {
	for _, r := range platformRanges {
		if chatID >= r.start && chatID < r.start+ChatIDRangeWidth {
			return r.platform
		}
	}
	return PlatformTelegram
}

// ChatIDRangeStart returns the start of platform's reserved synthetic
// ChatID band, and false if platform is PlatformTelegram (which has no
// reserved band — it uses real Telegram chat IDs directly) or unrecognized.
func ChatIDRangeStart(platform string) (int64, bool) {
	for _, r := range platformRanges {
		if r.platform == platform {
			return r.start, true
		}
	}
	return 0, false
}
