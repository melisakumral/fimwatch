package server

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/melisakumral/fimwatch/internal/baseline"
	"github.com/melisakumral/fimwatch/internal/diff"
	"github.com/melisakumral/fimwatch/internal/keys"
	"github.com/melisakumral/fimwatch/internal/scan"
	"github.com/melisakumral/fimwatch/internal/watch"
)

func fixture(t *testing.T) (string, *Server) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "etc")
	if err := os.MkdirAll(filepath.Join(dir, "ssh"), 0o750); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"hosts": "127.0.0.1 localhost\n", "passwd": "root:x:0:0\n", "ssh/sshd_config": "PermitRootLogin no\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	roots, err := scan.Roots([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	b := baseline.New(roots, []string{"*.tmp"}, scan.Scan(roots, scan.Options{}), time.Now())
	mon, err := watch.New(watch.Config{Baseline: b, Interval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{
		Addr:         "127.0.0.1:0",
		Token:        "secret",
		Monitor:      mon,
		Baseline:     b,
		Info:         &baseline.Info{Alg: keys.HMAC, KeyID: "abcd", Bytes: 99},
		BaselinePath: "demo",
		DisplayRoots: map[string]string{"etc": "/etc"},
		Demo:         true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return dir, s
}

func TestCheckBind(t *testing.T) {
	for _, a := range []string{"127.0.0.1:80", "[::1]:80", "localhost:1"} {
		if err := CheckBind(a, false); err != nil {
			t.Errorf("%s: %v", a, err)
		}
	}
	for _, a := range []string{"0.0.0.0:80", "192.0.2.1:80", ":80", "example.com:80"} {
		if err := CheckBind(a, false); err == nil {
			t.Errorf("%s accepted without -allow-remote", a)
		}
		if err := CheckBind(a, true); err != nil {
			t.Errorf("%s refused with -allow-remote: %v", a, err)
		}
	}
	if err := CheckBind("nonsense", true); err == nil {
		t.Error("bad address accepted")
	}
}

func TestNewValidates(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Error("empty config accepted")
	}
	_, s := fixture(t)
	if _, err := New(Config{Addr: "0.0.0.0:1", Monitor: s.cfg.Monitor, Baseline: s.cfg.Baseline}); err == nil {
		t.Error("remote bind accepted")
	}
	s2, err := New(Config{Addr: "127.0.0.1:0", Monitor: s.cfg.Monitor, Baseline: s.cfg.Baseline})
	if err != nil || len(s2.Token()) != 32 {
		t.Errorf("random token: %q %v", s2.Token(), err)
	}
}

func TestGuardAndHeaders(t *testing.T) {
	_, s := fixture(t)
	h := s.Handler()
	cases := []struct {
		name string
		mod  func(r *http.Request)
		code int
	}{
		{"none", func(*http.Request) {}, http.StatusUnauthorized},
		{"wrong", func(r *http.Request) { r.Header.Set(TokenHeader, "nope") }, http.StatusUnauthorized},
		{"header", func(r *http.Request) { r.Header.Set(TokenHeader, "secret") }, http.StatusOK},
		{"bearer", func(r *http.Request) { r.Header.Set("Authorization", "Bearer secret") }, http.StatusOK},
		{"query", func(r *http.Request) { r.URL.RawQuery = "token=secret" }, http.StatusOK},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/api/state", nil)
		c.mod(r)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.code {
			t.Errorf("%s: code %d, want %d", c.name, w.Code, c.code)
		}
		if w.Header().Get("Cache-Control") != "no-cache" || w.Header().Get("X-Frame-Options") != "DENY" {
			t.Errorf("%s: headers %v", c.name, w.Header())
		}
	}
	// The UI itself is public; only the API needs the token.
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'self'") {
		t.Errorf("index: %d %v", w.Code, w.Header())
	}
}

func getState(t *testing.T, h http.Handler) State {
	t.Helper()
	r := httptest.NewRequest("GET", "/api/state", nil)
	r.Header.Set(TokenHeader, "secret")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var st State
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil {
		t.Fatalf("state: %v\n%s", err, w.Body.String())
	}
	return st
}

func TestStateBeforeFirstScan(t *testing.T) {
	_, s := fixture(t)
	st := getState(t, s.Handler())
	if st.Version != 0 || len(st.Tree) != 5 || st.Summary.Total != 0 || st.Changes == nil || st.Events == nil {
		t.Errorf("initial state: %+v", st)
	}
	if st.Baseline.Roots[0].Path != "/etc" || !st.Demo || st.Baseline.Alg != "hmac-sha256" || !st.Baseline.Verified {
		t.Errorf("baseline view: %+v", st.Baseline)
	}
	if st.Baseline.Stats.Files != 3 || st.Baseline.Sizes[0].Count != 3 || len(st.Baseline.Largest) != 3 {
		t.Errorf("baseline stats: %+v", st.Baseline)
	}
}

func TestRecordBuildsState(t *testing.T) {
	dir, s := fixture(t)
	mon := s.cfg.Monitor
	s.Record(mon.Step())
	if err := os.Remove(filepath.Join(dir, "passwd")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ssh", "sshd_config"), []byte("PermitRootLogin yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "dropped"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.Record(mon.Step())
	st := getState(t, s.Handler())
	if st.Version != 2 || st.Scan.Cycle != 2 || len(st.History) != 2 || st.Summary.Total != 3 {
		t.Fatalf("state: version %d cycle %d history %d summary %+v", st.Version, st.Scan.Cycle, len(st.History), st.Summary)
	}
	if len(st.Events) != 3 || st.Events[0].Seq != 3 || st.Events[2].Seq != 1 {
		t.Errorf("events not newest first: %+v", st.Events)
	}
	status := map[string]Node{}
	for _, n := range st.Tree {
		status[n.Path] = n
	}
	if status["etc/passwd"].Status != string(diff.Deleted) || status["etc/dropped"].Status != string(diff.Added) ||
		status["etc/ssh/sshd_config"].Status != string(diff.Modified) || status["etc/hosts"].Status != "ok" {
		t.Errorf("tree statuses: %+v", status)
	}
	if status["etc/passwd"].Changed == 0 || status["etc/hosts"].Changed != 0 {
		t.Error("changed timestamps")
	}
}

func TestEventCaps(t *testing.T) {
	_, s := fixture(t)
	ev := make([]diff.Change, MaxEvents+10)
	for i := range ev {
		ev[i] = diff.Change{Kind: diff.Added, Path: "etc/x"}
	}
	for i := 0; i < MaxHistory+5; i++ {
		s.Record(watch.Cycle{N: i + 1, Events: ev})
	}
	st := s.State()
	if len(st.Events) != MaxEvents || len(st.History) != MaxHistory {
		t.Errorf("events %d history %d", len(st.Events), len(st.History))
	}
}

func TestScanEndpoint(t *testing.T) {
	_, s := fixture(t)
	r := httptest.NewRequest("POST", "/api/scan", nil)
	r.Header.Set(TokenHeader, "secret")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusAccepted {
		t.Errorf("code %d", w.Code)
	}
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/api/scan?token=secret", nil))
	if w.Code == http.StatusAccepted {
		t.Error("GET triggered a scan")
	}
}

func TestServeStreamsCycles(t *testing.T) {
	dir, s := fixture(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()
	base := "http://" + ln.Addr().String()
	resp, err := http.Get(base + "/api/events?token=secret")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content type %q", ct)
	}
	if err := os.WriteFile(filepath.Join(dir, "hosts"), []byte("changed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("POST", base+"/api/scan", nil)
	req.Header.Set(TokenHeader, "secret")
	sr, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = sr.Body.Close()
	lines := make(chan string)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case l, ok := <-lines:
			if !ok {
				t.Fatal("stream closed")
			}
			if strings.HasPrefix(l, "data: ") && strings.Contains(l, `"etc/hosts"`) {
				cancel()
				if err := <-done; err != nil {
					t.Errorf("Serve: %v", err)
				}
				return
			}
		case <-deadline:
			t.Fatal("no cycle event for the change")
		}
	}
}
