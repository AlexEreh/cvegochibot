package models

import "testing"

func TestPlatformForChatIDRealTelegramIDs(t *testing.T) {
	// Real Telegram chat IDs: positive (private chats/users) and negative
	// (groups/supergroups, which use a "-100" prefix convention), always
	// far below any reserved band's start (1e17).
	for _, chatID := range []int64{1, 123456789, -123456789, -1001234567890, 0} {
		if got := PlatformForChatID(chatID); got != PlatformTelegram {
			t.Errorf("PlatformForChatID(%d) = %q, want %q", chatID, got, PlatformTelegram)
		}
	}
}

func TestPlatformForChatIDReservedBands(t *testing.T) {
	tests := []struct {
		chatID int64
		want   string
	}{
		{IRCChatIDRangeStart, PlatformIRC},
		{IRCChatIDRangeStart + 1, PlatformIRC},
		{IRCChatIDRangeStart + ChatIDRangeWidth - 1, PlatformIRC},
		{MattermostChatIDRangeStart, PlatformMattermost},
		{MattermostChatIDRangeStart + 42, PlatformMattermost},
		{CLIChatIDRangeStart, PlatformCLI},
		{CLIChatIDRangeStart + 42, PlatformCLI},
	}
	for _, tt := range tests {
		if got := PlatformForChatID(tt.chatID); got != tt.want {
			t.Errorf("PlatformForChatID(%d) = %q, want %q", tt.chatID, got, tt.want)
		}
	}
}

// TestPlatformForChatIDBandBoundariesAreExclusive guards against an
// off-by-one that would misclassify the first ID of the next platform's
// band as belonging to the previous one.
func TestPlatformForChatIDBandBoundariesAreExclusive(t *testing.T) {
	if got := PlatformForChatID(IRCChatIDRangeStart + ChatIDRangeWidth); got != PlatformMattermost {
		t.Errorf("PlatformForChatID(IRC range end) = %q, want %q (start of the next band)", got, PlatformMattermost)
	}
	if got := PlatformForChatID(IRCChatIDRangeStart - 1); got != PlatformTelegram {
		t.Errorf("PlatformForChatID(IRC range start - 1) = %q, want %q", got, PlatformTelegram)
	}
}

func TestChatIDRangeStart(t *testing.T) {
	tests := []struct {
		platform  string
		wantStart int64
		wantOK    bool
	}{
		{PlatformIRC, IRCChatIDRangeStart, true},
		{PlatformMattermost, MattermostChatIDRangeStart, true},
		{PlatformCLI, CLIChatIDRangeStart, true},
		{PlatformTelegram, 0, false},
		{"unknown", 0, false},
	}
	for _, tt := range tests {
		start, ok := ChatIDRangeStart(tt.platform)
		if start != tt.wantStart || ok != tt.wantOK {
			t.Errorf("ChatIDRangeStart(%q) = (%d, %v), want (%d, %v)", tt.platform, start, ok, tt.wantStart, tt.wantOK)
		}
	}
}
