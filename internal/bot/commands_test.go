package bot

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mymmrac/telego"
)

func TestTopicIDOf(t *testing.T) {
	tests := []struct {
		name string
		msg  telego.Message
		want int
	}{
		{"no topic", telego.Message{}, 0},
		{"topic message", telego.Message{IsTopicMessage: true, MessageThreadID: 42}, 42},
		{"thread id without topic flag is ignored", telego.Message{MessageThreadID: 42}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := topicIDOf(tt.msg); got != tt.want {
				t.Errorf("topicIDOf() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestNormalizeWords(t *testing.T) {
	got := normalizeWords([]string{" Nginx ", "IPTABLES", "", "  ", "nft"})
	want := []string{"nginx", "iptables", "nft"}
	if len(got) != len(want) {
		t.Fatalf("normalizeWords() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("normalizeWords()[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestBulletList(t *testing.T) {
	got := bulletList([]string{"nginx", "iptables"})
	want := "• nginx\n• iptables"
	if got != want {
		t.Errorf("bulletList() = %q, want %q", got, want)
	}

	if got := bulletList(nil); got != "" {
		t.Errorf("bulletList(nil) = %q, want empty string", got)
	}
}

// A stored keyword or source name is attacker-controlled text echoed back
// into an HTML-parse-mode Telegram reply, so every place it's rendered must
// escape it; see the "settings menu" work for the corresponding
// discussion. bulletList and escapeJoin are the two shared rendering
// helpers responsible for that.
func TestBulletListEscapesHTML(t *testing.T) {
	got := bulletList([]string{"<b>nginx</b>", "a & b"})
	want := "• &lt;b&gt;nginx&lt;/b&gt;\n• a &amp; b"
	if got != want {
		t.Errorf("bulletList() = %q, want %q", got, want)
	}
}

func TestCommandForDisambiguatesBotUsername(t *testing.T) {
	b := &Bot{username: "my_bot"}
	predicate := b.commandFor("keywords")

	tests := []struct {
		name string
		text string
		want bool
	}{
		{"no username suffix", "/keywords", true},
		{"addressed to this bot", "/keywords@my_bot", true},
		{"addressed to this bot, case insensitive", "/keywords@My_Bot", true},
		{"addressed to a different bot", "/keywords@other_bot", false},
		{"different command", "/sources", false},
		{"not a command at all", "just chatting", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			update := telego.Update{Message: &telego.Message{Text: tt.text}}
			if got := predicate(context.Background(), update); got != tt.want {
				t.Errorf("commandFor(%q) predicate(%q) = %v, want %v", "keywords", tt.text, got, tt.want)
			}
		})
	}
}

func TestCommandForIgnoresNonMessageUpdates(t *testing.T) {
	b := &Bot{username: "my_bot"}
	predicate := b.commandFor("keywords")
	if predicate(context.Background(), telego.Update{}) {
		t.Error("predicate should be false for an update with no Message")
	}
}

func TestIsAnonymousChatAdminPost(t *testing.T) {
	tests := []struct {
		name string
		msg  telego.Message
		want bool
	}{
		{
			"posted anonymously as the chat itself",
			telego.Message{Chat: telego.Chat{ID: -100123}, SenderChat: &telego.Chat{ID: -100123}},
			true,
		},
		{
			"no sender chat (ordinary message)",
			telego.Message{Chat: telego.Chat{ID: -100123}},
			false,
		},
		{
			"sender chat is a different chat (e.g. a linked channel), not this one",
			telego.Message{Chat: telego.Chat{ID: -100123}, SenderChat: &telego.Chat{ID: -100999}},
			false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isAnonymousChatAdminPost(tt.msg); got != tt.want {
				t.Errorf("isAnonymousChatAdminPost() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestEscapeJoin(t *testing.T) {
	got := escapeJoin([]string{"<script>", "safe"})
	want := "&lt;script&gt;, safe"
	if got != want {
		t.Errorf("escapeJoin() = %q, want %q", got, want)
	}
}

func TestHumanizeSince(t *testing.T) {
	tests := []struct {
		name string
		ago  time.Duration
		want string
	}{
		{"seconds", 30 * time.Second, "меньше минуты назад"},
		{"minutes", 5 * time.Minute, "5 мин. назад"},
		{"hours", 3 * time.Hour, "3 ч. назад"},
		{"days", 2 * 24 * time.Hour, "2 дн. назад"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := humanizeSince(time.Now().Add(-tt.ago)); got != tt.want {
				t.Errorf("humanizeSince() = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestNoRawCyrillicAngleBracketsInSource guards against the class of bug
// that broke replies in production: a literal placeholder like "<имя>" in
// text sent with telego.ModeHTML (every b.reply call, unconditionally) is
// parsed by Telegram as an HTML start tag, and since no real Telegram tag
// name is Cyrillic, the whole message is rejected with "Unsupported start
// tag". Escaped as "&lt;имя&gt;" it renders correctly. This scans the
// package's own source rather than invoking handlers because doing so
// would need mocking telego.Bot.SendMessage, which nothing else in this
// suite does. The file list is discovered via glob rather than hardcoded,
// so a new file in the package is covered automatically instead of
// silently bypassing the guard until someone remembers to add it here.
func TestNoRawCyrillicAngleBracketsInSource(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("globbing package source files: %v", err)
	}
	if len(files) == 0 {
		t.Fatal("glob found no .go files — test is not actually checking anything")
	}

	cyrillicTag := regexp.MustCompile(`<[а-яА-ЯёЁ]`)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("reading %s: %v", f, err)
		}
		if loc := cyrillicTag.FindIndex(data); loc != nil {
			t.Errorf("%s:offset %d contains a raw '<' followed by a Cyrillic letter — escape it as &lt;...&gt; or Telegram's HTML parser will reject the message", f, loc[0])
		}
	}
}

func TestProviderStatusLines(t *testing.T) {
	b, store := testBot(t)
	store.lastRun = map[string]time.Time{"nvd": time.Now().Add(-10 * time.Minute)}

	got := b.providerStatusLines(context.Background(), []string{"nvd", "fstec"})

	if !strings.Contains(got, "NVD — опрошен 10 мин. назад") {
		t.Errorf("got = %q, want nvd's poll time under its human-readable name", got)
	}
	if !strings.Contains(got, "БДУ ФСТЭК — ещё ни разу не опрошен") {
		t.Errorf("got = %q, want fstec marked as never polled under its human-readable name", got)
	}
}
