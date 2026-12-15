// Package watch turns periodic scans into live change events.
//
// The standard library has no portable file notification API, so the
// monitor polls: every cycle walks the trees, reuses the previous digest
// of any file whose size, modification time and mode are unchanged, and
// only reads the suspects. Every FullEvery cycles it rehashes everything,
// which catches content edits that restore the old size and mtime.
package watch

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/melisakumral/fimwatch/internal/baseline"
	"github.com/melisakumral/fimwatch/internal/diff"
	"github.com/melisakumral/fimwatch/internal/scan"
)

// Defaults.
const (
	DefaultInterval  = 5 * time.Second
	DefaultFullEvery = 12
	MinInterval      = 200 * time.Millisecond
)

// Config configures a Monitor.
type Config struct {
	Baseline  *baseline.Baseline
	Interval  time.Duration // time between scans (default 5s, minimum 200ms)
	FullEvery int           // full rehash every n cycles; negative never (default 12)
	Now       func() time.Time
	Logger    *slog.Logger
}

// Cycle is the outcome of one scan.
type Cycle struct {
	N        int
	Started  time.Time
	Duration time.Duration
	Full     bool          // every file was read, no digest reused
	Stats    scan.Stats    // counts for this scan
	Events   []diff.Change // differences since the previous cycle
	Drift    []diff.Change // differences from the baseline
	Errors   []string
	Snapshot *scan.Snapshot
}

// Monitor scans the baseline's roots on a schedule.
type Monitor struct {
	cfg     Config
	matcher *scan.Matcher
	base    map[string]scan.Entry

	mu   sync.Mutex
	last map[string]scan.Entry
	n    int

	trigger chan struct{}
}

// New validates the configuration.
func New(cfg Config) (*Monitor, error) {
	if cfg.Baseline == nil {
		return nil, errors.New("watch: no baseline")
	}
	if cfg.Interval == 0 {
		cfg.Interval = DefaultInterval
	}
	if cfg.Interval < MinInterval {
		return nil, errors.New("watch: interval must be at least 200ms")
	}
	if cfg.FullEvery == 0 {
		cfg.FullEvery = DefaultFullEvery
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	m, err := cfg.Baseline.Matcher()
	if err != nil {
		return nil, err
	}
	base := cfg.Baseline.Map()
	return &Monitor{cfg: cfg, matcher: m, base: base, last: base, trigger: make(chan struct{}, 1)}, nil
}

// Interval returns the configured scan interval.
func (m *Monitor) Interval() time.Duration { return m.cfg.Interval }

// FullEvery returns the full-rehash period in cycles (negative: never).
func (m *Monitor) FullEvery() int { return m.cfg.FullEvery }

// Step runs one scan. The first cycle always reads every file and reports
// all drift from the baseline as events.
func (m *Monitor) Step() Cycle {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.n++
	full := m.n == 1 || (m.cfg.FullEvery > 0 && m.n%m.cfg.FullEvery == 0)
	opts := scan.Options{Exclude: m.matcher}
	if !full {
		opts.Prev = m.last
	}
	start := m.cfg.Now()
	snap := scan.Scan(m.cfg.Baseline.Roots, opts)
	c := Cycle{
		N:        m.n,
		Started:  start,
		Duration: snap.Stats.Duration,
		Full:     full,
		Stats:    snap.Stats,
		Events:   diff.Compare(m.last, snap.Entries),
		Drift:    diff.Compare(m.base, snap.Entries),
		Errors:   snap.Errors,
		Snapshot: snap,
	}
	m.last = snap.Entries
	if len(c.Events) > 0 {
		m.cfg.Logger.Info("changes detected", "cycle", c.N, "events", len(c.Events), "drift", len(c.Drift))
	} else {
		m.cfg.Logger.Debug("scan", "cycle", c.N, "full", full, "hashed", snap.Stats.Hashed, "took", snap.Stats.Duration)
	}
	return c
}

// Trigger asks Run to scan now instead of waiting for the next tick.
func (m *Monitor) Trigger() {
	select {
	case m.trigger <- struct{}{}:
	default: // a scan is already pending
	}
}

// Run scans immediately and then on every tick or trigger, passing each
// cycle to fn. It returns when ctx is done.
func (m *Monitor) Run(ctx context.Context, fn func(Cycle)) {
	fn(m.Step())
	t := time.NewTicker(m.cfg.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-m.trigger:
		}
		if ctx.Err() != nil {
			return
		}
		fn(m.Step())
	}
}
