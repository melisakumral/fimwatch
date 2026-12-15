// Package server hosts the fimwatch dashboard: the embedded UI, a JSON
// state document and a server-sent event stream fed by the scan monitor,
// all behind a constant-time token check.
package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/melisakumral/fimwatch/internal/baseline"
	"github.com/melisakumral/fimwatch/internal/diff"
	"github.com/melisakumral/fimwatch/internal/scan"
	"github.com/melisakumral/fimwatch/internal/watch"
)

// TokenHeader carries the access token on API requests.
const TokenHeader = "X-Fimwatch-Token" // #nosec G101 -- a header name, not a secret

// Config configures a Server.
type Config struct {
	Addr        string
	Token       string // random when empty
	AllowRemote bool
	Monitor     *watch.Monitor
	Baseline    *baseline.Baseline
	Info        *baseline.Info
	// BaselinePath and KeySource are shown on the baselines page.
	BaselinePath string
	KeySource    string
	// DisplayRoots replaces root paths by label in the UI (demo mode
	// shows "/etc" instead of a temporary directory).
	DisplayRoots map[string]string
	Demo         bool
	Version      string
	Now          func() time.Time
	Logger       *slog.Logger
}

// Server is the dashboard server.
type Server struct {
	cfg     Config
	base    map[string]scan.Entry
	started time.Time

	mu      sync.RWMutex
	version int
	last    *watch.Cycle
	events  []Event // newest first
	seq     int
	history []Point
	changed map[string]time.Time
	subs    map[chan string]struct{}
}

// New validates the configuration.
func New(cfg Config) (*Server, error) {
	if cfg.Monitor == nil || cfg.Baseline == nil {
		return nil, errors.New("server: monitor and baseline are required")
	}
	if err := CheckBind(cfg.Addr, cfg.AllowRemote); err != nil {
		return nil, err
	}
	if cfg.Token == "" {
		t, err := NewToken()
		if err != nil {
			return nil, err
		}
		cfg.Token = t
	}
	if cfg.Info == nil {
		cfg.Info = &baseline.Info{}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	return &Server{
		cfg:     cfg,
		base:    cfg.Baseline.Map(),
		started: cfg.Now(),
		changed: map[string]time.Time{},
		subs:    map[chan string]struct{}{},
	}, nil
}

// Token returns the access token.
func (s *Server) Token() string { return s.cfg.Token }

// NewToken returns a random 128-bit hex token.
func NewToken() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// CheckBind refuses non-loopback listen addresses unless allowRemote is set.
func CheckBind(addr string, allowRemote bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("listen address %q: %w", addr, err)
	}
	if allowRemote || host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("refusing to listen on %q: the dashboard binds to loopback only; pass -allow-remote to expose it", addr)
	}
	return nil
}

// Record folds a scan cycle into the dashboard state and notifies the
// event stream.
func (s *Server) Record(c watch.Cycle) {
	s.mu.Lock()
	s.version++
	s.last = &c
	type brief struct {
		Kind diff.Kind `json:"kind"`
		Path string    `json:"path"`
	}
	briefs := make([]brief, 0, len(c.Events))
	fresh := make([]Event, 0, len(c.Events))
	for _, ch := range c.Events {
		s.seq++
		fresh = append(fresh, Event{Seq: s.seq, Time: c.Started, Cycle: c.N, Kind: ch.Kind, Path: ch.Path, Type: ch.Type, Detail: ch.Detail})
		briefs = append(briefs, brief{ch.Kind, ch.Path})
		s.changed[ch.Path] = c.Started
	}
	// Newest first: reverse this cycle's events and put them in front.
	for i, j := 0, len(fresh)-1; i < j; i, j = i+1, j-1 {
		fresh[i], fresh[j] = fresh[j], fresh[i]
	}
	s.events = append(fresh, s.events...)
	if len(s.events) > MaxEvents {
		s.events = s.events[:MaxEvents]
	}
	s.history = append(s.history, Point{
		Cycle: c.N, Time: c.Started, Events: len(c.Events), Drift: len(c.Drift),
		Millis: float64(c.Duration.Microseconds()) / 1000, Hashed: c.Stats.Hashed, Reused: c.Stats.Reused, Full: c.Full,
	})
	if len(s.history) > MaxHistory {
		s.history = s.history[len(s.history)-MaxHistory:]
	}
	v := s.version
	s.mu.Unlock()
	data, _ := json.Marshal(map[string]any{"version": v, "cycle": c.N, "events": briefs, "drift": len(c.Drift)})
	s.broadcast("event: cycle\ndata: " + string(data) + "\n\n")
}

func (s *Server) broadcast(msg string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for ch := range s.subs {
		select {
		case ch <- msg:
		default: // a slow client misses an event and catches up on the next
		}
	}
}

func (s *Server) displayRoots() []RootView {
	out := make([]RootView, 0, len(s.cfg.Baseline.Roots))
	for _, r := range s.cfg.Baseline.Roots {
		p := r.Path
		if d, ok := s.cfg.DisplayRoots[r.Label]; ok {
			p = d
		}
		out = append(out, RootView{Label: r.Label, Path: p})
	}
	return out
}

// State builds the current dashboard state.
func (s *Server) State() State {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b := s.cfg.Baseline
	st := State{
		Version: s.version,
		Now:     s.cfg.Now(),
		Started: s.started,
		Demo:    s.cfg.Demo,
		Baseline: BaselineView{
			Path:      s.cfg.BaselinePath,
			Created:   b.Created,
			Alg:       string(s.cfg.Info.Alg),
			KeyID:     s.cfg.Info.KeyID,
			KeySource: s.cfg.KeySource,
			Bytes:     s.cfg.Info.Bytes,
			Verified:  true, // the server only starts with a verified baseline
			Roots:     s.displayRoots(),
			Exclude:   append([]string{}, b.Exclude...),
			Stats:     b.Stats(),
			Sizes:     sizeHistogram(b.Entries),
			Largest:   largest(b.Entries, 6),
		},
		Scan: ScanView{
			IntervalMs: s.cfg.Monitor.Interval().Milliseconds(),
			FullEvery:  s.cfg.Monitor.FullEvery(),
			Errors:     []string{},
		},
		Changes: []diff.Change{},
		Events:  append([]Event{}, s.events...),
		History: append([]Point{}, s.history...),
		Settings: SettingsView{
			Addr:        s.cfg.Addr,
			AllowRemote: s.cfg.AllowRemote,
			Symlinks:    "recorded with their target, never followed",
			Hashing:     "SHA-256, streamed through a 64 KiB buffer",
			Prefilter:   "size + mtime + mode; unchanged files keep their digest",
			Version:     s.cfg.Version,
		},
	}
	if c := s.last; c != nil {
		st.Scan.Cycle, st.Scan.Last, st.Scan.Full, st.Scan.Stats = c.N, c.Started, c.Full, c.Stats
		st.Scan.Millis = float64(c.Duration.Microseconds()) / 1000
		if c.Errors != nil {
			st.Scan.Errors = c.Errors
		}
		if c.Drift != nil {
			st.Changes = c.Drift
		}
	}
	st.Summary = diff.Summarize(st.Changes)
	st.Tree, st.TreeTruncated = buildTree(s.base, s.last, s.changed)
	return st
}

// Handler returns the HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	sub, err := fs.Sub(uiFS, "ui")
	if err != nil {
		panic(err) // the embedded tree is fixed at build time
	}
	mux.Handle("GET /", http.FileServer(http.FS(sub)))
	mux.Handle("GET /api/state", s.guard(http.HandlerFunc(s.handleState)))
	mux.Handle("GET /api/events", s.guard(http.HandlerFunc(s.handleEvents)))
	mux.Handle("POST /api/scan", s.guard(http.HandlerFunc(s.handleScan)))
	return headers(mux)
}

func headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-cache")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

// guard accepts the token from the header, a bearer token or, for
// EventSource which cannot set headers, the token query parameter.
func (s *Server) guard(next http.Handler) http.Handler {
	want := []byte(s.cfg.Token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get(TokenHeader)
		if got == "" {
			got = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		}
		if got == "" {
			got = r.URL.Query().Get("token")
		}
		if subtle.ConstantTimeCompare([]byte(got), want) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing or wrong token"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) handleState(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.State())
}

func (s *Server) handleScan(w http.ResponseWriter, _ *http.Request) {
	s.cfg.Monitor.Trigger()
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "scan queued"})
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Connection", "keep-alive")
	ch := make(chan string, 8)
	s.mu.Lock()
	s.subs[ch] = struct{}{}
	v := s.version
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.subs, ch)
		s.mu.Unlock()
	}()
	_, _ = fmt.Fprintf(w, "retry: 3000\nevent: hello\ndata: {\"version\":%d}\n\n", v)
	fl.Flush()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case msg := <-ch:
			_, _ = fmt.Fprint(w, msg)
		case <-ping.C:
			_, _ = fmt.Fprint(w, ": ping\n\n")
		}
		fl.Flush()
	}
}

// ListenAndServe serves until ctx is cancelled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.Addr)
	if err != nil {
		return err
	}
	return s.Serve(ctx, ln)
}

// Serve runs the monitor and serves on ln until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	go s.cfg.Monitor.Run(ctx, s.Record)
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		shut, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
		return nil
	}
}
