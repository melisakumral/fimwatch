package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/melisakumral/fimwatch/internal/keys"
)

type env struct {
	dir, tree, base, key string
}

func newEnv(t *testing.T) env {
	t.Helper()
	t.Setenv(keys.EnvVar, "")
	dir := t.TempDir()
	tree := filepath.Join(dir, "etc")
	if err := os.MkdirAll(filepath.Join(tree, "ssh"), 0o750); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"hosts": "127.0.0.1 localhost\n", "ssh/sshd_config": "PermitRootLogin no\n", "x.swp": "tmp"} {
		if err := os.WriteFile(filepath.Join(tree, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return env{dir: dir, tree: tree, base: filepath.Join(dir, "state", "baseline"), key: filepath.Join(dir, "state", "fim.key")}
}

func call(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestHelpVersionUnknown(t *testing.T) {
	code, out, _ := call()
	if code != 0 || !strings.Contains(out, "fimwatch init") || !strings.Contains(out, "Exit status") {
		t.Errorf("help: %d %s", code, out)
	}
	if code, out, _ := call("version"); code != 0 || !strings.HasPrefix(out, "fimwatch ") {
		t.Errorf("version: %d %s", code, out)
	}
	if code, _, errs := call("bogus"); code != exitUsage || !strings.Contains(errs, "unknown command") {
		t.Errorf("unknown: %d %s", code, errs)
	}
	if code, _, _ := call("check", "-h"); code != 0 {
		t.Errorf("check -h: %d", code)
	}
}

func TestInitCheckCycle(t *testing.T) {
	e := newEnv(t)
	code, out, errs := call("init", "-b", e.base, "-key", e.key, "-exclude", "*.swp", e.tree)
	if code != 0 {
		t.Fatalf("init: %d %s %s", code, out, errs)
	}
	for _, want := range []string{"new key", "signed    hmac-sha256", "recorded  4 entries", "1 excluded"} {
		if !strings.Contains(out, want) {
			t.Errorf("init output missing %q:\n%s", want, out)
		}
	}
	if code, out, _ := call("check", "-b", e.base, "-key", e.key); code != 0 || !strings.Contains(out, "no changes") {
		t.Errorf("clean check: %d\n%s", code, out)
	}
	// Re-running init must not clobber the baseline.
	if code, _, errs := call("init", "-b", e.base, "-key", e.key, e.tree); code != exitFailure || !strings.Contains(errs, "-force") {
		t.Errorf("second init: %d %s", code, errs)
	}
	if err := os.WriteFile(filepath.Join(e.tree, "ssh", "sshd_config"), []byte("PermitRootLogin yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.tree, "new.swp"), []byte("ignored"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ = call("check", "-b", e.base, "-key", e.key, "-format", "json")
	if code != exitChanges {
		t.Fatalf("drift check exit %d, want %d\n%s", code, exitChanges, out)
	}
	var r struct {
		Summary struct{ Modified, Total int }
		Changes []struct{ Kind, Path string }
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatal(err)
	}
	if r.Summary.Total != 1 || r.Changes[0].Path != "etc/ssh/sshd_config" {
		t.Errorf("report: %+v", r)
	}
	if code, out, _ := call("check", "-b", e.base, "-key", e.key, "-format", "markdown", "-fast"); code != exitChanges || !strings.Contains(out, "| modified |") {
		t.Errorf("markdown: %d\n%s", code, out)
	}
	if code, _, _ := call("check", "-b", e.base, "-key", e.key, "-format", "xml"); code != exitUsage {
		t.Errorf("bad format: %d", code)
	}
	if code, _, _ := call("init", "-b", e.base, "-key", e.key, "-force", e.tree); code != 0 {
		t.Errorf("init -force: %d", code)
	}
	if code, _, _ := call("check", "-b", e.base, "-key", e.key); code != 0 {
		t.Errorf("check after re-baseline: %d", code)
	}
}

func TestTamperedBaselineRefused(t *testing.T) {
	e := newEnv(t)
	if code, _, errs := call("init", "-b", e.base, "-key", e.key, e.tree); code != 0 {
		t.Fatal(errs)
	}
	data, err := os.ReadFile(e.base)
	if err != nil {
		t.Fatal(err)
	}
	var env map[string]any
	if err := json.Unmarshal(data, &env); err != nil {
		t.Fatal(err)
	}
	env["signature"] = strings.Repeat("A", len(env["signature"].(string)))
	data, _ = json.Marshal(env)
	if err := os.WriteFile(e.base, data, 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errs := call("check", "-b", e.base, "-key", e.key)
	if code != exitTampered || !strings.Contains(errs, "REFUSED") {
		t.Errorf("tampered: %d %s", code, errs)
	}
	if code, _, _ := call("watch", "-b", e.base, "-key", e.key); code != exitTampered {
		t.Errorf("watch on tampered baseline: %d", code)
	}
	if code, _, _ := call("serve", "-b", e.base, "-key", e.key); code != exitTampered {
		t.Errorf("serve on tampered baseline: %d", code)
	}
}

func TestEd25519PublicKeyVerifies(t *testing.T) {
	e := newEnv(t)
	code, out, errs := call("init", "-alg", "ed25519", "-b", e.base, "-key", e.key, e.tree)
	if code != 0 || !strings.Contains(out, "public") {
		t.Fatalf("init: %d %s %s", code, out, errs)
	}
	if code, _, errs := call("check", "-b", e.base, "-key", e.key+".pub"); code != 0 {
		t.Errorf("check with public key: %d %s", code, errs)
	}
	// A public key cannot create a baseline.
	if code, _, errs := call("init", "-force", "-b", e.base, "-key", e.key+".pub", e.tree); code == 0 || !strings.Contains(errs, "public key") {
		t.Errorf("init with public key: %d %s", code, errs)
	}
	// The algorithm of an existing key cannot be switched silently.
	if code, _, errs := call("init", "-force", "-alg", "hmac", "-b", e.base, "-key", e.key, e.tree); code == 0 || !strings.Contains(errs, "not hmac") {
		t.Errorf("alg mismatch: %d %s", code, errs)
	}
}

func TestKeyFromEnvironment(t *testing.T) {
	e := newEnv(t)
	t.Setenv(keys.EnvVar, hex.EncodeToString(bytes.Repeat([]byte{7}, 32)))
	code, out, errs := call("init", "-b", e.base, e.tree)
	if code != 0 || !strings.Contains(out, "$FIMWATCH_KEY") || strings.Contains(out, "new key") {
		t.Fatalf("init with env key: %d %s %s", code, out, errs)
	}
	if code, _, _ := call("check", "-b", e.base); code != 0 {
		t.Errorf("check with env key: %d", code)
	}
	t.Setenv(keys.EnvVar, hex.EncodeToString(bytes.Repeat([]byte{8}, 32)))
	if code, _, _ := call("check", "-b", e.base); code != exitTampered {
		t.Errorf("check with another env key: %d", code)
	}
	t.Setenv(keys.EnvVar, "short")
	if code, _, _ := call("init", "-force", "-b", e.base, e.tree); code != exitFailure {
		t.Errorf("bad env key: %d", code)
	}
}

func TestUsageErrors(t *testing.T) {
	e := newEnv(t)
	if code, _, _ := call("init", "-b", e.base, "-key", e.key); code != exitUsage {
		t.Errorf("init without dirs: %d", code)
	}
	if code, _, _ := call("init", "-alg", "rsa", "-b", e.base, "-key", e.key, e.tree); code != exitFailure {
		t.Errorf("bad alg: %d", code)
	}
	if code, _, errs := call("check", "-b", e.base, "-key", e.key); code != exitFailure || !strings.Contains(errs, "fimwatch init") {
		t.Errorf("missing key: %d %s", code, errs)
	}
	if code, _, _ := call("watch", "-format", "xml"); code != exitUsage {
		t.Errorf("watch format: %d", code)
	}
	if code, _, _ := call("serve", "-addr", "0.0.0.0:0", "-demo"); code != exitFailure {
		t.Errorf("remote bind: %d", code)
	}
}

func TestParseArgsInterleaved(t *testing.T) {
	fs := newFlagSet("t", io.Discard)
	var ex listFlag
	fs.Var(&ex, "exclude", "")
	pos, err := parseArgs(fs, []string{"a", "-exclude", "x,y", "b", "-exclude", " z "})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(pos, " ") != "a b" || ex.String() != "x,y,z" {
		t.Errorf("pos %v exclude %v", pos, ex)
	}
}

// syncBuffer is a goroutine-safe writer for commands that keep running.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func stoppable(t *testing.T) context.CancelFunc {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	old := runCtx
	runCtx = func() (context.Context, context.CancelFunc) { return ctx, cancel }
	t.Cleanup(func() { runCtx = old; cancel() })
	return cancel
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestWatchPrintsEvents(t *testing.T) {
	e := newEnv(t)
	if code, _, errs := call("init", "-b", e.base, "-key", e.key, e.tree); code != 0 {
		t.Fatal(errs)
	}
	if err := os.Remove(filepath.Join(e.tree, "hosts")); err != nil {
		t.Fatal(err)
	}
	cancel := stoppable(t)
	var out syncBuffer
	done := make(chan int)
	go func() {
		done <- run([]string{"watch", "-b", e.base, "-key", e.key, "-format", "json", "-interval", "200ms"}, &out, io.Discard)
	}()
	waitFor(t, func() bool { return strings.Contains(out.String(), `"kind":"deleted"`) })
	cancel()
	if code := <-done; code != 0 {
		t.Errorf("watch exit %d", code)
	}
	var ev struct{ Kind, Path string }
	line := strings.SplitN(out.String(), "\n", 2)[0]
	if err := json.Unmarshal([]byte(line), &ev); err != nil || ev.Path != "etc/hosts" {
		t.Errorf("event line %q: %v", line, err)
	}
}

func TestServeDemo(t *testing.T) {
	t.Setenv(keys.EnvVar, "")
	cancel := stoppable(t)
	addrc := make(chan string, 1)
	old := serveListening
	serveListening = func(a string) { addrc <- a }
	t.Cleanup(func() { serveListening = old })
	var out syncBuffer
	done := make(chan int)
	go func() {
		done <- run([]string{"serve", "-demo", "-addr", "127.0.0.1:0", "-token", "t0k", "-interval", "200ms", "-log-level", "error"}, &out, io.Discard)
	}()
	var addr string
	select {
	case addr = <-addrc:
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not start")
	}
	if !strings.Contains(out.String(), "token=t0k#/overview") {
		t.Errorf("url not printed: %s", out.String())
	}
	var st struct {
		Demo     bool
		Summary  struct{ Total int }
		Baseline struct{ Roots []struct{ Path string } }
	}
	waitFor(t, func() bool {
		req, _ := http.NewRequest("GET", "http://"+addr+"/api/state", nil)
		req.Header.Set("X-Fimwatch-Token", "t0k")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return false
		}
		defer func() { _ = resp.Body.Close() }()
		_ = json.NewDecoder(resp.Body).Decode(&st)
		return st.Summary.Total > 0
	})
	if !st.Demo || !strings.HasPrefix(st.Baseline.Roots[0].Path, "/etc") {
		t.Errorf("demo state: %+v", st)
	}
	cancel()
	if code := <-done; code != 0 {
		t.Errorf("serve exit %d", code)
	}
}
