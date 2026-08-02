// Package textutil holds small, dependency-free text-parsing helpers
// shared by internal/bot (Telegram) and internal/frontend (every other
// platform) — kept out of both so neither has to import the other just to
// reuse a tokenizer.
package textutil

import (
	"strings"
	"unicode"
)

// quotePairs maps each supported opening quote rune to its matching
// closing quote rune, so a phrase can be entered as one keyword/argument
// unit instead of several separate single-word ones. Several styles are
// supported because mobile keyboards (notably iOS) auto-substitute smart
// quotes for a typed straight '"', and Russian typography conventionally
// uses guillemets — a user typing a phrase has no reason to know which
// glyph their keyboard actually produced.
var quotePairs = map[rune]rune{
	'"': '"', // straight (U+0022)
	'“': '”', // curly double (U+201C / U+201D)
	'«': '»', // guillemets (U+00AB / U+00BB)
	'„': '”', // German-style low-9 open / curly close (U+201E / U+201D)
}

// SplitPhrases splits s into words and quoted phrases: text outside quotes
// is split on whitespace exactly like strings.Fields, while a span wrapped
// in any of quotePairs's opening/closing runes becomes a single entry
// regardless of the whitespace inside it (e.g. `"remote code execution"
// nginx` yields ["remote code execution", "nginx"]). An opening quote with
// no matching close later in the string is treated as an ordinary
// whitespace-delimited word rather than swallowing the rest of the input.
func SplitPhrases(s string) []string {
	runes := []rune(s)
	var out []string

	for i := 0; i < len(runes); {
		if unicode.IsSpace(runes[i]) {
			i++
			continue
		}

		if closeRune, isOpen := quotePairs[runes[i]]; isOpen {
			if end := indexRuneFrom(runes, closeRune, i+1); end != -1 {
				if phrase := strings.TrimSpace(string(runes[i+1 : end])); phrase != "" {
					out = append(out, phrase)
				}
				i = end + 1
				continue
			}
		}

		start := i
		for i < len(runes) && !unicode.IsSpace(runes[i]) {
			i++
		}
		out = append(out, string(runes[start:i]))
	}

	return out
}

func indexRuneFrom(runes []rune, target rune, from int) int {
	for i := from; i < len(runes); i++ {
		if runes[i] == target {
			return i
		}
	}
	return -1
}

// NormalizeWords lowercases and trims every entry of words, dropping any
// that end up empty.
func NormalizeWords(words []string) []string {
	out := make([]string, 0, len(words))
	for _, w := range words {
		w = strings.ToLower(strings.TrimSpace(w))
		if w != "" {
			out = append(out, w)
		}
	}
	return out
}
