package bot

import (
	"context"
	"strings"
	"testing"

	"github.com/alexereshkin/cvegochibot/internal/models"
)

// TestNotifyRejectsNonTelegramPlatform and
// TestNotifyDigestRejectsNonTelegramPlatform guard scanner.Notifier's
// platform routing contract: Bot only ever implements Telegram, so a
// misrouted call for another platform must fail loudly here rather than
// silently calling Telegram's API with a chatID that was never a real
// Telegram chat. Both return before touching b.tg, so — unlike the
// telegram-platform path — they're testable without a real *telego.Bot
// (see testBot's doc comment / this package's established handler-testing
// limitation).
func TestNotifyRejectsNonTelegramPlatform(t *testing.T) {
	b, _ := testBot(t)
	err := b.Notify(context.Background(), models.PlatformIRC, models.IRCChatIDRangeStart, 0, models.MatchResult{}, models.Vulnerability{}, nil)
	if err == nil {
		t.Fatal("Notify() error = nil, want an error for a non-Telegram platform")
	}
	if !strings.Contains(err.Error(), models.PlatformIRC) {
		t.Errorf("Notify() error = %q, want it to mention the offending platform %q", err, models.PlatformIRC)
	}
}

func TestNotifyDigestRejectsNonTelegramPlatform(t *testing.T) {
	b, _ := testBot(t)
	err := b.NotifyDigest(context.Background(), models.PlatformMattermost, models.MattermostChatIDRangeStart, 0, nil)
	if err == nil {
		t.Fatal("NotifyDigest() error = nil, want an error for a non-Telegram platform")
	}
	if !strings.Contains(err.Error(), models.PlatformMattermost) {
		t.Errorf("NotifyDigest() error = %q, want it to mention the offending platform %q", err, models.PlatformMattermost)
	}
}
