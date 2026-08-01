package bot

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
			got := splitPhrases(tt.input)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("splitPhrases(%q) = %#v, want %#v", tt.input, got, tt.want)
			}
		})
	}
}
