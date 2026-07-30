package bot

import (
	"context"
	"testing"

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

func TestCommandArgs(t *testing.T) {
	got := commandArgs("/addkeyword nginx iptables  nft")
	want := []string{"nginx", "iptables", "nft"}
	if len(got) != len(want) {
		t.Fatalf("commandArgs() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("commandArgs()[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestCommandArgsEmpty(t *testing.T) {
	if got := commandArgs("/keywords"); len(got) != 0 {
		t.Errorf("commandArgs() = %v, want empty", got)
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
	predicate := b.commandFor("addkeyword")

	tests := []struct {
		name string
		text string
		want bool
	}{
		{"no username suffix", "/addkeyword nginx", true},
		{"addressed to this bot", "/addkeyword@my_bot nginx", true},
		{"addressed to this bot, case insensitive", "/addkeyword@My_Bot nginx", true},
		{"addressed to a different bot", "/addkeyword@other_bot nginx", false},
		{"different command", "/delkeyword nginx", false},
		{"not a command at all", "just chatting", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			update := telego.Update{Message: &telego.Message{Text: tt.text}}
			if got := predicate(context.Background(), update); got != tt.want {
				t.Errorf("commandFor(%q) predicate(%q) = %v, want %v", "addkeyword", tt.text, got, tt.want)
			}
		})
	}
}

func TestCommandForIgnoresNonMessageUpdates(t *testing.T) {
	b := &Bot{username: "my_bot"}
	predicate := b.commandFor("addkeyword")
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
