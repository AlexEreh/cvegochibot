package bot

import (
	"fmt"
	"html"
	"strings"

	"github.com/alexereshkin/cvegochibot/internal/models"
)

const maxDescriptionLength = 500

// formatVulnerability renders v as an HTML-formatted Telegram message body.
// match identifies which keyword (and, if any, which named block) caused
// this notification. related lists every other source known to also report
// the same underlying vulnerability (v.Source itself excluded); when
// non-empty, it's rendered as an "also see" cross-reference list at the end
// of the message.
func formatVulnerability(match models.MatchResult, v models.Vulnerability, related []models.Ref) string {
	var sb strings.Builder

	fmt.Fprintf(&sb, "🛡 <b>%s</b>\n", html.EscapeString(v.ID))
	if v.Title != "" && v.Title != v.ID {
		fmt.Fprintf(&sb, "%s\n", html.EscapeString(truncate(v.Title, 200)))
	}

	sb.WriteString("Источник: ")
	if v.URL != "" {
		fmt.Fprintf(&sb, "<a href=\"%s\"><b>%s</b></a>", html.EscapeString(v.URL), html.EscapeString(displaySourceName(v.Source)))
	} else {
		fmt.Fprintf(&sb, "<b>%s</b>", html.EscapeString(displaySourceName(v.Source)))
	}
	if match.Block != "" {
		fmt.Fprintf(&sb, " · блок: <code>%s</code>", html.EscapeString(match.Block))
	}
	fmt.Fprintf(&sb, " · совпадение по фразе: <code>%s</code>\n", html.EscapeString(match.Keyword))

	if v.CVSSScore > 0 || v.Severity != "" {
		fmt.Fprintf(&sb, "CVSS: <b>%.1f</b>", v.CVSSScore)
		if v.Severity != "" {
			fmt.Fprintf(&sb, " (%s)", html.EscapeString(v.Severity))
		}
		sb.WriteString("\n")
	}

	if !v.Published.IsZero() {
		fmt.Fprintf(&sb, "Опубликовано: %s\n", v.Published.Format("2006-01-02"))
	}

	if len(v.Products) > 0 {
		fmt.Fprintf(&sb, "Затронуто: %s\n", html.EscapeString(strings.Join(v.Products, ", ")))
	}

	if desc := truncate(v.Description, maxDescriptionLength); desc != "" {
		fmt.Fprintf(&sb, "\n%s\n", html.EscapeString(desc))
	}

	if others := otherSources(v.Source, related); len(others) > 0 {
		lines := make([]string, 0, len(others))
		for _, ref := range others {
			lines = append(lines, fmt.Sprintf("• %s: %s", html.EscapeString(displaySourceName(ref.Source)), html.EscapeString(ref.URL)))
		}
		fmt.Fprintf(&sb, "\n\nТакже упоминается в:\n%s", strings.Join(lines, "\n"))
	}

	return sb.String()
}

// Source registry names, as registered in internal/sources' provider
// constructors (cmd/bot/main.go's buildRegistry) — duplicated here as
// constants, rather than referencing each provider package's own
// unexported name constant, since internal/bot only depends on the
// sources.Provider interface, not any concrete provider type.
const (
	sourceNVD   = "nvd"
	sourceFSTEC = "fstec"
	sourceKEV   = "kev"
	sourceGHSA  = "ghsa"
)

// displaySourceName maps a source's internal registry name (used in
// config, commands, and callback_data) to a human-readable label for
// anything shown to the user, instead of the bare lowercase registry key
// (or, previously, an all-caps version of it — "FSTEC" reads far less
// clearly than "БДУ ФСТЭК" to someone who didn't write this code).
func displaySourceName(source string) string {
	switch source {
	case sourceNVD:
		return "NVD"
	case sourceFSTEC:
		return "БДУ ФСТЭК"
	case sourceKEV:
		return "CISA KEV"
	case sourceGHSA:
		return "GHSA"
	default:
		return strings.ToUpper(source)
	}
}

// displaySourceNames maps displaySourceName over sources, for rendering a
// list (e.g. /lookback's per-result source list).
func displaySourceNames(sources []string) []string {
	out := make([]string, len(sources))
	for i, s := range sources {
		out[i] = displaySourceName(s)
	}
	return out
}

// otherSources returns related filtered to exclude source (the primary
// entry already shown above in the message), and entries with no URL to
// link to.
func otherSources(source string, related []models.Ref) []models.Ref {
	out := make([]models.Ref, 0, len(related))
	for _, ref := range related {
		if ref.Source == source || ref.URL == "" {
			continue
		}
		out = append(out, ref)
	}
	return out
}

// digestChunkSize bounds how many entries one digest message shows,
// mirroring lookbackPageSize's rationale — a scope that accumulated a large
// backlog before its digest went out renders as a handful of messages
// instead of one that risks exceeding Telegram's per-message length limit.
const digestChunkSize = 30

// chunkDigestEntries splits entries into digestChunkSize-sized groups,
// preserving order. Always returns at least one (possibly empty) chunk, so
// callers don't need a separate empty-slice case — though in practice
// NotifyDigest is only ever invoked with a non-empty slice (see
// Scanner.sendDueDigests, which skips scopes with nothing queued).
func chunkDigestEntries(entries []models.DigestEntry) [][]models.DigestEntry {
	if len(entries) == 0 {
		return [][]models.DigestEntry{entries}
	}
	chunks := make([][]models.DigestEntry, 0, (len(entries)+digestChunkSize-1)/digestChunkSize)
	for start := 0; start < len(entries); start += digestChunkSize {
		chunks = append(chunks, entries[start:min(start+digestChunkSize, len(entries))])
	}
	return chunks
}

// formatDigest renders one chunk of a scope's digest as an HTML-formatted
// Telegram message body: a header with the digest's total entry count
// (across every chunk, not just this one — mirroring /lookback's header,
// which shows the grand total on every page) and a page indicator when the
// digest needed more than one message, followed by one compact line per
// entry in this chunk.
func formatDigest(chunk []models.DigestEntry, page, totalPages, total int) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "📋 Дайджест уязвимостей: <b>%d</b>", total)
	if totalPages > 1 {
		fmt.Fprintf(&sb, " (стр. %d из %d)", page, totalPages)
	}
	sb.WriteString("\n\n")
	for _, e := range chunk {
		sb.WriteString(digestLine(e))
	}
	return sb.String()
}

// digestLine renders one digest entry: the ID as a link (as in
// lookbackLine, avoiding a separate URL line), a truncated title, the list
// of sources reporting it, and — if the match came from a named block
// rather than the scope's default keyword set — which one, so the digest
// stays legible when several blocks feed the same scope's digest.
func digestLine(e models.DigestEntry) string {
	id := html.EscapeString(e.GroupKey)
	title := html.EscapeString(truncate(e.Title, 80))
	sources := html.EscapeString(strings.Join(displaySourceNames(e.Sources), ", "))
	block := ""
	if e.Block != "" {
		block = fmt.Sprintf(" · блок: <code>%s</code>", html.EscapeString(e.Block))
	}

	if e.URL != "" {
		return fmt.Sprintf("🔹 <a href=\"%s\">%s</a> — %s [%s]%s\n", html.EscapeString(e.URL), id, title, sources, block)
	}
	return fmt.Sprintf("🔹 %s — %s [%s]%s\n", id, title, sources, block)
}

func truncate(s string, n int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= n {
		return string(r)
	}
	return string(r[:n]) + "…"
}
