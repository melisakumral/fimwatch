// Package report renders check results as an aligned table, JSON or
// Markdown, and formats single watch events as log lines.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/melisakumral/fimwatch/internal/diff"
	"github.com/melisakumral/fimwatch/internal/keys"
	"github.com/melisakumral/fimwatch/internal/scan"
)

// Formats lists the supported output formats.
var Formats = []string{"table", "json", "markdown"}

// ParseFormat validates a format name; "md" is accepted for markdown.
func ParseFormat(s string) (string, error) {
	switch strings.ToLower(s) {
	case "table", "":
		return "table", nil
	case "json":
		return "json", nil
	case "markdown", "md":
		return "markdown", nil
	}
	return "", fmt.Errorf("unknown format %q (want %s)", s, strings.Join(Formats, ", "))
}

// Report is the result of comparing a scan with a baseline.
type Report struct {
	Baseline string        `json:"baseline"`
	Created  time.Time     `json:"baseline_created"`
	Alg      keys.Alg      `json:"alg"`
	KeyID    string        `json:"key_id"`
	Checked  time.Time     `json:"checked"`
	Roots    []scan.Root   `json:"roots"`
	Stats    scan.Stats    `json:"stats"`
	Errors   []string      `json:"errors,omitempty"`
	Summary  diff.Summary  `json:"summary"`
	Changes  []diff.Change `json:"changes"`
}

// Write renders r in the given format.
func Write(w io.Writer, format string, r Report) error {
	if r.Changes == nil {
		r.Changes = []diff.Change{}
	}
	switch format {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	case "markdown":
		return writeMarkdown(w, r)
	case "table", "":
		return writeTable(w, r)
	}
	return fmt.Errorf("unknown format %q", format)
}

func roots(rs []scan.Root) string {
	var parts []string
	for _, r := range rs {
		parts = append(parts, r.Path)
	}
	return strings.Join(parts, ", ")
}

func scanLine(s scan.Stats) string {
	return fmt.Sprintf("%d entries (%d files, %d dirs, %d symlinks), %d hashed (%s), %d reused, %d excluded, %s",
		s.Entries(), s.Files, s.Dirs, s.Symlinks, s.Hashed, Bytes(s.BytesHashed), s.Reused, s.Excluded,
		s.Duration.Round(time.Millisecond))
}

func writeTable(w io.Writer, r Report) error {
	var b strings.Builder
	fmt.Fprintf(&b, "baseline  %s (%s, key %s, taken %s)\n", r.Baseline, r.Alg, r.KeyID, r.Created.Format(time.RFC3339))
	fmt.Fprintf(&b, "roots     %s\n", roots(r.Roots))
	fmt.Fprintf(&b, "scanned   %s\n", scanLine(r.Stats))
	for _, e := range r.Errors {
		fmt.Fprintf(&b, "unreadable %s\n", e)
	}
	b.WriteString("\n")
	if len(r.Changes) > 0 {
		tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, "KIND\tTYPE\tPATH\tDETAIL")
		for _, c := range r.Changes {
			_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", strings.ToUpper(string(c.Kind)), c.Type, c.Path, c.Detail)
		}
		_ = tw.Flush()
		b.WriteString("\n")
	}
	b.WriteString(r.Summary.String() + "\n")
	_, err := io.WriteString(w, b.String())
	return err
}

func mdEscape(s string) string {
	return strings.NewReplacer("|", `\|`, "`", "'", "\n", " ").Replace(s)
}

func writeMarkdown(w io.Writer, r Report) error {
	var b strings.Builder
	b.WriteString("# fimwatch check\n\n")
	fmt.Fprintf(&b, "- Baseline: `%s` (%s, key `%s`, taken %s)\n", mdEscape(r.Baseline), r.Alg, r.KeyID, r.Created.Format(time.RFC3339))
	fmt.Fprintf(&b, "- Roots: %s\n", mdEscape(roots(r.Roots)))
	fmt.Fprintf(&b, "- Checked: %s\n", r.Checked.Format(time.RFC3339))
	fmt.Fprintf(&b, "- Scan: %s\n\n", scanLine(r.Stats))
	b.WriteString("| Modified | Deleted | Added | Perm | Total |\n|---:|---:|---:|---:|---:|\n")
	s := r.Summary
	fmt.Fprintf(&b, "| %d | %d | %d | %d | %d |\n\n", s.Modified, s.Deleted, s.Added, s.Perm, s.Total)
	if len(r.Changes) == 0 {
		b.WriteString("No changes since the baseline.\n")
	} else {
		b.WriteString("| Kind | Type | Path | Detail |\n|---|---|---|---|\n")
		for _, c := range r.Changes {
			fmt.Fprintf(&b, "| %s | %s | `%s` | %s |\n", c.Kind, c.Type, mdEscape(c.Path), mdEscape(c.Detail))
		}
	}
	if len(r.Errors) > 0 {
		b.WriteString("\n## Unreadable\n\n")
		for _, e := range r.Errors {
			fmt.Fprintf(&b, "- %s\n", mdEscape(e))
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// EventLine formats one watch event: "15:04:05  MODIFIED  etc/hosts  detail".
func EventLine(t time.Time, c diff.Change) string {
	return fmt.Sprintf("%s  %-8s  %s  %s", t.Format("15:04:05"), strings.ToUpper(string(c.Kind)), c.Path, c.Detail)
}

// Bytes formats a byte count with binary units.
func Bytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
