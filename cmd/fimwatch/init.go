package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/melisakumral/fimwatch/internal/baseline"
	"github.com/melisakumral/fimwatch/internal/keys"
	"github.com/melisakumral/fimwatch/internal/report"
	"github.com/melisakumral/fimwatch/internal/scan"
)

func init() {
	register(command{
		name:    "init",
		usage:   "init [flags] dir...",
		summary: "fingerprint directories and write a signed baseline",
		run:     runInit,
	})
}

func runInit(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("init", stderr)
	out := fs.String("b", defaultBaseline, "baseline file to write")
	var k keyOpts
	k.bind(fs, "key file; created with mode 0600 when missing (default: $"+keys.EnvVar+" if set)")
	algName := fs.String("alg", "hmac-sha256", "signature for a new key: hmac-sha256 or ed25519")
	var exclude listFlag
	fs.Var(&exclude, "exclude", "glob to skip, repeatable (e.g. '*.swp', 'var/log/**')")
	force := fs.Bool("force", false, "overwrite an existing baseline")
	dirs, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(dirs) == 0 {
		return exitError{code: exitUsage, msg: "name at least one directory to fingerprint"}
	}
	if _, err := os.Stat(*out); err == nil && !*force {
		return fmt.Errorf("%s exists; pass -force to replace the baseline", *out)
	}
	alg, err := keys.ParseAlg(*algName)
	if err != nil {
		return err
	}
	key, source, err := initKey(fs, &k, alg, stdout)
	if err != nil {
		return err
	}
	if !key.CanSign() {
		return fmt.Errorf("%s holds only a public key; init needs the private key", source)
	}
	roots, err := scan.Roots(dirs)
	if err != nil {
		return err
	}
	m, err := scan.NewMatcher(exclude)
	if err != nil {
		return err
	}
	snap := scan.Scan(roots, scan.Options{Exclude: m})
	b := baseline.New(roots, m.Patterns(), snap, time.Now())
	if err := baseline.Save(*out, b, key); err != nil {
		return err
	}
	st := snap.Stats
	_, _ = fmt.Fprintf(stdout, "baseline  %s\n", *out)
	_, _ = fmt.Fprintf(stdout, "signed    %s, key %s (%s)\n", key.Alg(), key.ID(), source)
	for _, r := range roots {
		_, _ = fmt.Fprintf(stdout, "root      %s -> %s\n", r.Label, r.Path)
	}
	_, _ = fmt.Fprintf(stdout, "recorded  %d entries: %d files (%s), %d dirs, %d symlinks, %d other; %d excluded, %s\n",
		st.Entries(), st.Files, report.Bytes(st.Bytes), st.Dirs, st.Symlinks, st.Other, st.Excluded,
		st.Duration.Round(time.Millisecond))
	for _, e := range snap.Errors {
		_, _ = fmt.Fprintf(stderr, "unreadable %s\n", e)
	}
	return nil
}

// initKey loads the configured key or creates one. A new Ed25519 key also
// gets a public half next to it for hosts that only verify.
func initKey(fs *flag.FlagSet, k *keyOpts, alg keys.Alg, stdout io.Writer) (*keys.Key, string, error) {
	key, source, err := k.load(fs)
	if err == nil {
		if explicit(fs, "alg") && key.Alg() != alg {
			return nil, "", fmt.Errorf("%s is a %s key, not %s", source, key.Alg(), alg)
		}
		return key, source, nil
	}
	if source == "$"+keys.EnvVar {
		return nil, "", err
	}
	if _, statErr := os.Stat(k.path); !errors.Is(statErr, os.ErrNotExist) {
		return nil, "", err // the key exists but is unusable: never replace it
	}
	key, err = keys.Generate(alg)
	if err != nil {
		return nil, "", err
	}
	if err := keys.Save(k.path, key); err != nil {
		return nil, "", err
	}
	_, _ = fmt.Fprintf(stdout, "new key   %s (mode 0600, keep it off the watched host if you can)\n", k.path)
	if alg == keys.Ed25519 {
		pub := k.path + ".pub"
		if err := keys.Save(pub, key.Public()); err != nil {
			return nil, "", err
		}
		_, _ = fmt.Fprintf(stdout, "public    %s (enough for check, watch and serve)\n", pub)
	}
	return key, k.path, nil
}
