package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/melisakumral/fimwatch/internal/keys"
	"github.com/melisakumral/fimwatch/internal/report"
	"github.com/melisakumral/fimwatch/internal/watch"
)

func init() {
	register(command{
		name:    "watch",
		usage:   "watch [flags]",
		summary: "rescan on an interval and print every change as it happens",
		run:     runWatch,
	})
}

// runCtx lets tests stop long-running commands; it is a signal context
// otherwise.
var runCtx = func() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

// watchOpts are the scan schedule flags shared by watch and serve.
type watchOpts struct {
	interval  time.Duration
	fullEvery int
}

func (w *watchOpts) bind(fs interface {
	DurationVar(*time.Duration, string, time.Duration, string)
	IntVar(*int, string, int, string)
}) {
	fs.DurationVar(&w.interval, "interval", watch.DefaultInterval, "time between scans (minimum 200ms)")
	fs.IntVar(&w.fullEvery, "full-every", watch.DefaultFullEvery, "rehash every file every n scans; -1 never")
}

func runWatch(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("watch", stderr)
	path := fs.String("b", defaultBaseline, "baseline file")
	var k keyOpts
	k.bind(fs, "key file, or the .pub file of an Ed25519 key (default: $"+keys.EnvVar+" if set)")
	var w watchOpts
	w.bind(fs)
	format := fs.String("format", "table", "event format: table (one line per event) or json (one object per line)")
	if _, err := parseArgs(fs, args); err != nil {
		return err
	}
	if *format != "table" && *format != "json" {
		return exitError{code: exitUsage, msg: "watch -format must be table or json"}
	}
	key, _, err := k.load(fs)
	if err != nil {
		return err
	}
	b, _, err := loadBaseline(*path, key)
	if err != nil {
		return err
	}
	mon, err := watch.New(watch.Config{Baseline: b, Interval: w.interval, FullEvery: w.fullEvery})
	if err != nil {
		return err
	}
	if *format == "table" {
		_, _ = fmt.Fprintf(stdout, "watching %d baseline entries every %s (full rehash every %d scans); Ctrl-C to stop\n",
			len(b.Entries), w.interval, w.fullEvery)
	}
	enc := json.NewEncoder(stdout)
	ctx, stop := runCtx()
	defer stop()
	mon.Run(ctx, func(c watch.Cycle) {
		for _, ev := range c.Events {
			if *format == "json" {
				_ = enc.Encode(struct {
					Time  time.Time `json:"time"`
					Cycle int       `json:"cycle"`
					Kind  string    `json:"kind"`
					Path  string    `json:"path"`
					Type  string    `json:"type"`
					Info  string    `json:"detail"`
				}{c.Started.UTC(), c.N, string(ev.Kind), ev.Path, string(ev.Type), ev.Detail})
				continue
			}
			_, _ = fmt.Fprintln(stdout, report.EventLine(c.Started, ev))
		}
		for _, e := range c.Errors {
			_, _ = fmt.Fprintf(stderr, "unreadable %s\n", e)
		}
	})
	return nil
}
