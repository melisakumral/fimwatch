package demo

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/melisakumral/fimwatch/internal/diff"
	"github.com/melisakumral/fimwatch/internal/scan"
)

func build(t *testing.T) (string, []scan.Root, *scan.Snapshot) {
	t.Helper()
	root, err := Build(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	roots, err := scan.Roots([]string{root})
	if err != nil {
		t.Fatal(err)
	}
	return root, roots, scan.Scan(roots, scan.Options{})
}

func TestBuild(t *testing.T) {
	root, _, snap := build(t)
	if filepath.Base(root) != "etc" {
		t.Errorf("root = %s", root)
	}
	if snap.Stats.Files != len(Files()) {
		t.Errorf("files = %d, want %d", snap.Stats.Files, len(Files()))
	}
	if len(snap.Errors) != 0 {
		t.Errorf("errors: %v", snap.Errors)
	}
	for _, f := range Files() {
		if strings.Contains(f.Body, "192.168.") || strings.Contains(f.Body, "10.0.") {
			t.Errorf("%s uses a private address instead of a documentation range", f.Path)
		}
	}
	if _, ok := snap.Entries["etc/ssh/sshd_config"]; !ok {
		t.Error("sshd_config missing")
	}
}

func TestBuildTwiceIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	if _, err := Build(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := Build(dir); err != nil {
		t.Fatalf("rebuilding over read-only files: %v", err)
	}
}

func TestMutatorChangesAreDetected(t *testing.T) {
	root, roots, base := build(t)
	m := NewMutator(root, 7)
	acts, err := m.Seed(6)
	if err != nil {
		t.Fatal(err)
	}
	if len(acts) != 6 || m.Pending() != 6 {
		t.Fatalf("seed: %d actions, %d pending", len(acts), m.Pending())
	}
	cur := scan.Scan(roots, scan.Options{})
	changed := map[string]bool{}
	for _, c := range diff.Compare(base.Entries, cur.Entries) {
		changed[c.Path] = true
	}
	for _, a := range acts {
		if !strings.HasPrefix(a.Path, "etc/") || a.Note == "" {
			t.Errorf("action %+v", a)
		}
		if !changed[a.Path] {
			t.Errorf("%s %s not detected by a full scan", a.Kind, a.Path)
		}
	}
}

func TestMutatorRevertsToBaseline(t *testing.T) {
	root, roots, base := build(t)
	m := NewMutator(root, 42)
	for i := 0; i < 60; i++ {
		if _, err := m.Step(); err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
		if m.Pending() > m.MaxPending {
			t.Fatalf("pending %d exceeds cap", m.Pending())
		}
	}
	for m.Pending() > 0 {
		a, err := m.revert()
		if err != nil {
			t.Fatal(err)
		}
		if a.Kind != "revert" {
			t.Errorf("revert returned %+v", a)
		}
	}
	cur := scan.Scan(roots, scan.Options{})
	for _, c := range diff.Compare(base.Entries, cur.Entries) {
		if c.Type == scan.Dir && c.Kind == diff.Added {
			continue // a directory created for an added file may remain
		}
		t.Errorf("left behind: %s %s %s", c.Kind, c.Path, c.Detail)
	}
	if _, err := m.revert(); err == nil {
		t.Error("revert with nothing pending succeeded")
	}
}

func TestStealthKeepsSizeAndMtime(t *testing.T) {
	root, _, _ := build(t)
	m := NewMutator(root, 1)
	p := filepath.Join(root, "ld.so.conf")
	before, _ := os.Stat(p)
	a, err := m.stealth("ld.so.conf")
	if err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(p)
	if a.Kind != "stealth" || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		t.Errorf("stealth edit changed size or mtime: %v %v", before, after)
	}
	data, _ := os.ReadFile(p)
	if string(data) == "include /etc/ld.so.conf.d/*.conf\n" {
		t.Error("content unchanged")
	}
}

func TestRun(t *testing.T) {
	root, _, _ := build(t)
	m := NewMutator(root, 3)
	ctx, cancel := context.WithCancel(context.Background())
	got := make(chan Action, 8)
	done := make(chan struct{})
	go func() {
		m.Run(ctx, 10*time.Millisecond, func(a Action, err error) {
			if err != nil {
				t.Error(err)
			}
			select {
			case got <- a:
			default:
			}
		})
		close(done)
	}()
	select {
	case <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("no action")
	}
	cancel()
	<-done
}
