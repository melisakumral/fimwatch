package main

import (
	"fmt"
	"io"
	"time"

	"github.com/melisakumral/fimwatch/internal/diff"
	"github.com/melisakumral/fimwatch/internal/keys"
	"github.com/melisakumral/fimwatch/internal/report"
	"github.com/melisakumral/fimwatch/internal/scan"
)

func init() {
	register(command{
		name:    "check",
		usage:   "check [flags]",
		summary: "verify the baseline signature and report drift (exit 3 on changes)",
		run:     runCheck,
	})
}

func runCheck(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("check", stderr)
	path := fs.String("b", defaultBaseline, "baseline file")
	var k keyOpts
	k.bind(fs, "key file, or the .pub file of an Ed25519 key (default: $"+keys.EnvVar+" if set)")
	format := fs.String("format", "table", "output format: table, json or markdown")
	fast := fs.Bool("fast", false, "trust size, mtime and mode: hash only files whose metadata changed")
	if _, err := parseArgs(fs, args); err != nil {
		return err
	}
	f, err := report.ParseFormat(*format)
	if err != nil {
		return exitError{code: exitUsage, msg: err.Error()}
	}
	key, _, err := k.load(fs)
	if err != nil {
		return err
	}
	b, info, err := loadBaseline(*path, key)
	if err != nil {
		return err
	}
	m, err := b.Matcher()
	if err != nil {
		return err
	}
	base := b.Map()
	opts := scan.Options{Exclude: m}
	if *fast {
		opts.Prev = base
	}
	snap := scan.Scan(b.Roots, opts)
	changes := diff.Compare(base, snap.Entries)
	r := report.Report{
		Baseline: *path,
		Created:  b.Created,
		Alg:      info.Alg,
		KeyID:    info.KeyID,
		Checked:  time.Now().UTC().Truncate(time.Second),
		Roots:    b.Roots,
		Stats:    snap.Stats,
		Errors:   snap.Errors,
		Summary:  diff.Summarize(changes),
		Changes:  changes,
	}
	if err := report.Write(stdout, f, r); err != nil {
		return err
	}
	if len(changes) > 0 {
		return exitError{code: exitChanges}
	}
	if len(snap.Errors) > 0 {
		return fmt.Errorf("%d paths could not be read", len(snap.Errors))
	}
	return nil
}
