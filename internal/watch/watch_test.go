package watch

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/melisakumral/fimwatch/internal/baseline"
	"github.com/melisakumral/fimwatch/internal/diff"
	"github.com/melisakumral/fimwatch/internal/scan"
)

func setup(t *testing.T, exclude ...string) (string, *baseline.Baseline) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "etc")
	if err := os.MkdirAll(filepath.Join(dir, "ssh"), 0o750); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"hosts": "127.0.0.1 localhost\n", "ssh/sshd_config": "PermitRootLogin no\n", "skip.tmp": "x"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	roots, err := scan.Roots([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	m, _ := scan.NewMatcher(exclude)
	snap := scan.Scan(roots, scan.Options{Exclude: m})
	return dir, baseline.New(roots, exclude, snap, time.Now())
}

func kinds(cs []diff.Change) map[string]diff.Kind {
	m := map[string]diff.Kind{}
	for _, c := range cs {
		m[c.Path] = c.Kind
	}
	return m
}

func TestStepEventsAndDrift(t *testing.T) {
	dir, b := setup(t, "*.tmp")
	m, err := New(Config{Baseline: b, FullEvery: -1})
	if err != nil {
		t.Fatal(err)
	}
	c := m.Step()
	if c.N != 1 || !c.Full || len(c.Events) != 0 || len(c.Drift) != 0 || c.Snapshot == nil {
		t.Fatalf("first cycle = %+v", c)
	}
	if err := os.WriteFile(filepath.Join(dir, "ssh", "sshd_config"), []byte("PermitRootLogin yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "hosts")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "dropped.sh"), []byte("#!/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ignored.tmp"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	c = m.Step()
	if c.Full {
		t.Error("second cycle should use the prefilter")
	}
	want := map[string]diff.Kind{"etc/ssh/sshd_config": diff.Modified, "etc/hosts": diff.Deleted, "etc/dropped.sh": diff.Added}
	got := kinds(c.Events)
	for p, k := range want {
		if got[p] != k {
			t.Errorf("event %s = %s, want %s (all: %v)", p, got[p], k, got)
		}
	}
	if len(c.Events) != 3 || len(c.Drift) != 3 {
		t.Errorf("events %d drift %d", len(c.Events), len(c.Drift))
	}
	// Nothing changes: no new events, drift stays.
	c = m.Step()
	if len(c.Events) != 0 || len(c.Drift) != 3 {
		t.Errorf("idle cycle: events %d drift %d", len(c.Events), len(c.Drift))
	}
	if c.Stats.Hashed != 0 {
		t.Errorf("idle cycle hashed %d files", c.Stats.Hashed)
	}
	// Restore the deleted file: event "added", drift shrinks.
	if err := os.WriteFile(filepath.Join(dir, "hosts"), []byte("127.0.0.1 localhost\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c = m.Step()
	if kinds(c.Events)["etc/hosts"] != diff.Added || len(c.Drift) != 2 {
		t.Errorf("restore: events %v drift %d", kinds(c.Events), len(c.Drift))
	}
}

func TestFirstCycleReportsExistingDrift(t *testing.T) {
	dir, b := setup(t)
	if err := os.Remove(filepath.Join(dir, "hosts")); err != nil {
		t.Fatal(err)
	}
	m, _ := New(Config{Baseline: b})
	c := m.Step()
	if kinds(c.Events)["etc/hosts"] != diff.Deleted || len(c.Drift) != 1 {
		t.Errorf("first cycle: %+v", c.Events)
	}
}

func TestFullRehashCatchesRestoredMtime(t *testing.T) {
	dir, b := setup(t)
	m, _ := New(Config{Baseline: b, FullEvery: 3})
	m.Step()
	p := filepath.Join(dir, "hosts")
	fi, _ := os.Stat(p)
	if err := os.WriteFile(p, []byte("127.6.6.6 localhost\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, fi.ModTime(), fi.ModTime()); err != nil {
		t.Fatal(err)
	}
	c2 := m.Step()
	if len(c2.Events) != 0 {
		t.Skip("file system did not keep the restored mtime; prefilter saw the edit")
	}
	c3 := m.Step()
	if !c3.Full || kinds(c3.Events)["etc/hosts"] != diff.Modified {
		t.Errorf("full cycle: full=%v events=%v", c3.Full, kinds(c3.Events))
	}
}

func TestPermChange(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows exposes only the read-only bit")
	}
	dir, b := setup(t)
	m, _ := New(Config{Baseline: b})
	m.Step()
	if err := os.Chmod(filepath.Join(dir, "hosts"), 0o666); err != nil {
		t.Fatal(err)
	}
	c := m.Step()
	if kinds(c.Events)["etc/hosts"] != diff.Perm {
		t.Errorf("events = %v", kinds(c.Events))
	}
}

func TestReadOnlyToggle(t *testing.T) {
	// The read-only bit is the one mode change every platform reports.
	dir, b := setup(t)
	m, _ := New(Config{Baseline: b})
	m.Step()
	p := filepath.Join(dir, "hosts")
	if err := os.Chmod(p, 0o400); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(p, 0o600) }()
	c := m.Step()
	if kinds(c.Events)["etc/hosts"] != diff.Perm {
		t.Errorf("events = %v", kinds(c.Events))
	}
}

func TestConfig(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Error("missing baseline accepted")
	}
	_, b := setup(t)
	if _, err := New(Config{Baseline: b, Interval: time.Millisecond}); err == nil {
		t.Error("tiny interval accepted")
	}
	b.Exclude = []string{"[bad"}
	if _, err := New(Config{Baseline: b}); err == nil {
		t.Error("bad exclude accepted")
	}
	b.Exclude = nil
	m, err := New(Config{Baseline: b})
	if err != nil {
		t.Fatal(err)
	}
	if m.Interval() != DefaultInterval || m.FullEvery() != DefaultFullEvery {
		t.Errorf("defaults: %v %d", m.Interval(), m.FullEvery())
	}
}

func TestRunAndTrigger(t *testing.T) {
	_, b := setup(t)
	m, _ := New(Config{Baseline: b, Interval: time.Hour})
	ctx, cancel := context.WithCancel(context.Background())
	cycles := make(chan Cycle, 4)
	done := make(chan struct{})
	go func() {
		m.Run(ctx, func(c Cycle) { cycles <- c })
		close(done)
	}()
	first := <-cycles
	m.Trigger()
	m.Trigger() // coalesced
	select {
	case second := <-cycles:
		if second.N != first.N+1 {
			t.Errorf("cycle numbers %d then %d", first.N, second.N)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("trigger did not start a scan")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}
