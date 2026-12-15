package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/melisakumral/fimwatch/internal/diff"
	"github.com/melisakumral/fimwatch/internal/keys"
	"github.com/melisakumral/fimwatch/internal/scan"
)

func sample() Report {
	changes := []diff.Change{
		{Kind: diff.Modified, Path: "etc/ssh/sshd_config", Type: scan.File, Detail: "sha256 aaaa -> bbbb"},
		{Kind: diff.Added, Path: "etc/cron.d/a|b", Type: scan.File, Detail: "new file, 3 B, mode 0644"},
	}
	return Report{
		Baseline: "/var/lib/fimwatch/baseline.json",
		Created:  time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC),
		Alg:      keys.HMAC,
		KeyID:    "0011223344556677",
		Checked:  time.Date(2026, 3, 2, 9, 0, 0, 0, time.UTC),
		Roots:    []scan.Root{{Label: "etc", Path: "/etc"}},
		Stats:    scan.Stats{Files: 10, Dirs: 3, Hashed: 10, BytesHashed: 2048, Duration: 12 * time.Millisecond},
		Errors:   []string{"etc/shadow: permission denied"},
		Summary:  diff.Summarize(changes),
		Changes:  changes,
	}
}

func TestTable(t *testing.T) {
	var b bytes.Buffer
	if err := Write(&b, "table", sample()); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"baseline  /var/lib/fimwatch/baseline.json (hmac-sha256, key 0011223344556677",
		"13 entries (10 files, 3 dirs, 0 symlinks), 10 hashed (2.0 KiB)",
		"unreadable etc/shadow: permission denied",
		"KIND      TYPE  PATH",
		"MODIFIED  file  etc/ssh/sshd_config",
		"2 changes: 1 modified, 0 deleted, 1 added, 0 perm",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("table missing %q:\n%s", want, out)
		}
	}
}

func TestTableClean(t *testing.T) {
	r := sample()
	r.Changes, r.Summary, r.Errors = nil, diff.Summary{}, nil
	var b bytes.Buffer
	if err := Write(&b, "", r); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "KIND") || !strings.HasSuffix(b.String(), "no changes\n") {
		t.Errorf("clean table:\n%s", b.String())
	}
}

func TestJSON(t *testing.T) {
	var b bytes.Buffer
	r := sample()
	r.Changes = nil
	if err := Write(&b, "json", r); err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(b.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["alg"] != "hmac-sha256" || got["key_id"] != "0011223344556677" {
		t.Errorf("json = %v", got)
	}
	if cs, ok := got["changes"].([]any); !ok || len(cs) != 0 {
		t.Errorf("changes should be an empty array, got %v", got["changes"])
	}
}

func TestMarkdown(t *testing.T) {
	var b bytes.Buffer
	if err := Write(&b, "markdown", sample()); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"# fimwatch check",
		"| 1 | 0 | 1 | 0 | 2 |",
		"| modified | file | `etc/ssh/sshd_config` | sha256 aaaa -> bbbb |",
		"`etc/cron.d/a\\|b`",
		"## Unreadable",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("markdown missing %q:\n%s", want, out)
		}
	}
	r := sample()
	r.Changes, r.Errors = nil, nil
	b.Reset()
	_ = Write(&b, "markdown", r)
	if !strings.Contains(b.String(), "No changes since the baseline.") {
		t.Error("clean markdown")
	}
}

func TestFormats(t *testing.T) {
	for in, want := range map[string]string{"": "table", "TABLE": "table", "json": "json", "md": "markdown", "markdown": "markdown"} {
		got, err := ParseFormat(in)
		if err != nil || got != want {
			t.Errorf("ParseFormat(%q) = %s, %v", in, got, err)
		}
	}
	if _, err := ParseFormat("xml"); err == nil {
		t.Error("xml accepted")
	}
	if err := Write(&bytes.Buffer{}, "xml", sample()); err == nil {
		t.Error("Write accepted xml")
	}
}

func TestEventLineAndBytes(t *testing.T) {
	c := diff.Change{Kind: diff.Perm, Path: "etc/shadow", Detail: "mode 0640 -> 0666"}
	got := EventLine(time.Date(2026, 1, 1, 8, 5, 9, 0, time.UTC), c)
	if got != "08:05:09  PERM      etc/shadow  mode 0640 -> 0666" {
		t.Errorf("EventLine = %q", got)
	}
	for n, want := range map[int64]string{0: "0 B", 1023: "1023 B", 1024: "1.0 KiB", 1536: "1.5 KiB", 5 << 20: "5.0 MiB", 3 << 30: "3.0 GiB"} {
		if got := Bytes(n); got != want {
			t.Errorf("Bytes(%d) = %s, want %s", n, got, want)
		}
	}
}
