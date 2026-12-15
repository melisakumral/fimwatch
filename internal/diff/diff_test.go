package diff

import (
	"strings"
	"testing"

	"github.com/melisakumral/fimwatch/internal/scan"
)

func entries(es ...scan.Entry) map[string]scan.Entry {
	m := map[string]scan.Entry{}
	for _, e := range es {
		m[e.Path] = e
	}
	return m
}

func file(p, hash string, size int64, mode uint32) scan.Entry {
	return scan.Entry{Path: p, Type: scan.File, Hash: hash, Size: size, Mode: mode}
}

func TestCompare(t *testing.T) {
	old := entries(
		scan.Entry{Path: "etc", Type: scan.Dir, Mode: 0o755, ModTime: 1},
		file("etc/hosts", "aaaaaaaaaaaaaaaa", 10, 0o644),
		file("etc/passwd", "bbbb", 20, 0o644),
		file("etc/shadow", "cccc", 30, 0o640),
		file("etc/sudoers", "dddd", 40, 0o440),
		scan.Entry{Path: "etc/link", Type: scan.Symlink, Target: "hosts"},
		file("etc/swap", "eeee", 5, 0o644),
	)
	cur := entries(
		scan.Entry{Path: "etc", Type: scan.Dir, Mode: 0o755, ModTime: 99}, // mtime only: ignored
		file("etc/hosts", "ffffffffffffffff", 12, 0o644),                  // modified
		file("etc/shadow", "cccc", 30, 0o666),                             // perm
		file("etc/sudoers", "9999", 40, 0o666),                            // modified + perm
		scan.Entry{Path: "etc/link", Type: scan.Symlink, Target: "/tmp/x"},
		scan.Entry{Path: "etc/swap", Type: scan.Symlink, Target: "/dev/null"}, // type change
		file("etc/cron.d/new", "1111", 3, 0o644),                              // added
	)
	got := Compare(old, cur)
	want := []struct {
		kind Kind
		path string
	}{
		{Added, "etc/cron.d/new"},
		{Modified, "etc/hosts"},
		{Modified, "etc/link"},
		{Deleted, "etc/passwd"},
		{Perm, "etc/shadow"},
		{Modified, "etc/sudoers"},
		{Perm, "etc/sudoers"},
		{Modified, "etc/swap"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d changes: %+v", len(got), got)
	}
	for i, w := range want {
		if got[i].Kind != w.kind || got[i].Path != w.path {
			t.Errorf("change %d = %s %s, want %s %s", i, got[i].Kind, got[i].Path, w.kind, w.path)
		}
	}
	details := map[string]string{
		"etc/hosts":      "sha256 aaaaaaaaaaaa -> ffffffffffff, size 10 -> 12 B",
		"etc/link":       "target hosts -> /tmp/x",
		"etc/passwd":     "was file, 20 B, mode 0644",
		"etc/shadow":     "mode 0640 -> 0666",
		"etc/swap":       "type file -> symlink",
		"etc/cron.d/new": "new file, 3 B, mode 0644",
	}
	for _, c := range got {
		if d, ok := details[c.Path]; ok && c.Detail != d {
			t.Errorf("%s detail = %q, want %q", c.Path, c.Detail, d)
		}
	}
	if got[0].Old != nil || got[0].New == nil || got[3].New != nil || got[3].Old == nil {
		t.Error("old/new pointers wrong for added/deleted")
	}
}

func TestCompareUnreadableHash(t *testing.T) {
	// An empty hash (unreadable file) with the same size is not a change.
	old := entries(file("etc/x", "aaaa", 5, 0o600))
	cur := entries(file("etc/x", "", 5, 0o600))
	if got := Compare(old, cur); len(got) != 0 {
		t.Errorf("got %+v", got)
	}
	cur = entries(file("etc/x", "", 6, 0o600))
	got := Compare(old, cur)
	if len(got) != 1 || !strings.Contains(got[0].Detail, "-> ?") {
		t.Errorf("got %+v", got)
	}
}

func TestCompareEqual(t *testing.T) {
	m := entries(file("a", "1", 1, 0o600), scan.Entry{Path: "d", Type: scan.Dir, Mode: 0o750})
	if got := Compare(m, m); len(got) != 0 {
		t.Errorf("identical sets differ: %+v", got)
	}
	if got := Compare(nil, nil); len(got) != 0 {
		t.Errorf("empty sets differ: %+v", got)
	}
}

func TestDescribe(t *testing.T) {
	old := entries(
		scan.Entry{Path: "d", Type: scan.Dir, Mode: 0o750},
		scan.Entry{Path: "l", Type: scan.Symlink, Target: "x"},
		scan.Entry{Path: "o", Type: scan.Other},
	)
	got := Compare(old, nil)
	want := map[string]string{"d": "was directory, mode 0750", "l": "was symlink -> x", "o": "was other"}
	for _, c := range got {
		if c.Detail != want[c.Path] {
			t.Errorf("%s: %q", c.Path, c.Detail)
		}
	}
}

func TestSummary(t *testing.T) {
	cs := []Change{{Kind: Modified}, {Kind: Added}, {Kind: Added}, {Kind: Perm}, {Kind: Deleted}}
	s := Summarize(cs)
	if s != (Summary{Modified: 1, Deleted: 1, Added: 2, Perm: 1, Total: 5}) {
		t.Errorf("summary = %+v", s)
	}
	if s.String() != "5 changes: 1 modified, 1 deleted, 2 added, 1 perm" {
		t.Errorf("String() = %q", s.String())
	}
	if Summarize(nil).String() != "no changes" {
		t.Error("empty summary")
	}
	if Summarize(cs[:1]).String() != "1 change: 1 modified, 0 deleted, 0 added, 0 perm" {
		t.Errorf("singular: %q", Summarize(cs[:1]).String())
	}
	if len(Kinds()) != 4 || Kind("x").rank() != 4 {
		t.Error("kinds")
	}
}
