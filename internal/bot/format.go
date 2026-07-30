package bot

import (
	"fmt"
	"html"
	"strings"

	"github.com/alexereshkin/cvegochibot/internal/models"
)

const maxDescriptionLength = 500

// formatVulnerability renders v as an HTML-formatted Telegram message body.
// related lists every other source known to also report the same
// underlying vulnerability (v.Source itself excluded); when non-empty, it's
// rendered as an "also see" cross-reference list at the end of the message.
func formatVulnerability(keyword string, v models.Vulnerability, related []models.Ref) string {
	var sb strings.Builder

	fmt.Fprintf(&sb, "🛡 <b>%s</b>\n", html.EscapeString(v.ID))
	if v.Title != "" && v.Title != v.ID {
		fmt.Fprintf(&sb, "%s\n", html.EscapeString(truncate(v.Title, 200)))
	}

	fmt.Fprintf(&sb, "Источник: <b>%s</b> · совпадение по слову: <code>%s</code>\n",
		html.EscapeString(strings.ToUpper(v.Source)), html.EscapeString(keyword))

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

	if v.URL != "" {
		fmt.Fprintf(&sb, "\n%s", html.EscapeString(v.URL))
	}

	if others := otherSources(v.Source, related); len(others) > 0 {
		lines := make([]string, 0, len(others))
		for _, ref := range others {
			lines = append(lines, fmt.Sprintf("• %s: %s", html.EscapeString(strings.ToUpper(ref.Source)), html.EscapeString(ref.URL)))
		}
		fmt.Fprintf(&sb, "\n\nТакже упоминается в:\n%s", strings.Join(lines, "\n"))
	}

	return sb.String()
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

func truncate(s string, n int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= n {
		return string(r)
	}
	return string(r[:n]) + "…"
}
