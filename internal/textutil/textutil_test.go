package textutil

import (
	"reflect"
	"testing"
)

func TestSplitPhrases(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{"single word", "nginx", []string{"nginx"}},
		{"several words", "nginx iptables nft", []string{"nginx", "iptables", "nft"}},
		{"extra whitespace collapses", "  nginx    iptables  ", []string{"nginx", "iptables"}},
		{"empty input", "", nil},
		{"straight quotes make one phrase", `"remote code execution" nginx`, []string{"remote code execution", "nginx"}},
		{"curly double quotes (iOS smart quotes)", `“remote code execution” nginx`, []string{"remote code execution", "nginx"}},
		{"guillemets (Russian typography)", `«remote code execution» nginx`, []string{"remote code execution", "nginx"}},
		{"German-style low-9 open quote", `„remote code execution” nginx`, []string{"remote code execution", "nginx"}},
		{"multiple phrases", `"remote code execution" "denial of service"`, []string{"remote code execution", "denial of service"}},
		{"phrase in the middle", `nginx "remote code execution" iptables`, []string{"nginx", "remote code execution", "iptables"}},
		{"unterminated quote treated as literal word", `nginx "remote code`, []string{"nginx", `"remote`, "code"}},
		{"empty quotes ignored", `"" nginx`, []string{"nginx"}},
		{"quote content is trimmed", `"  remote code execution  " nginx`, []string{"remote code execution", "nginx"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := SplitPhrases(tt.input)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("SplitPhrases(%q) = %#v, want %#v", tt.input, got, tt.want)
			}
		})
	}
}

func TestNormalizeWords(t *testing.T) {
	got := NormalizeWords([]string{" Nginx ", "IPTABLES", "", "  ", "nft"})
	want := []string{"nginx", "iptables", "nft"}
	if len(got) != len(want) {
		t.Fatalf("NormalizeWords() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("NormalizeWords()[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}
