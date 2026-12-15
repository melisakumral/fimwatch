package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/melisakumral/fimwatch/internal/baseline"
	"github.com/melisakumral/fimwatch/internal/keys"
)

// Default file names, relative to the working directory.
const (
	defaultBaseline = "fimwatch.baseline"
	defaultKey      = "fimwatch.key"
)

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

// parseArgs parses flags that may appear before, between or after the
// positional arguments, and returns the positional ones.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

// listFlag collects a repeatable string flag; each value may also hold a
// comma-separated list.
type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }

func (l *listFlag) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*l = append(*l, p)
		}
	}
	return nil
}

// keyOpts are the flags that locate the signing key.
type keyOpts struct {
	path string
}

func (k *keyOpts) bind(fs *flag.FlagSet, help string) {
	fs.StringVar(&k.path, "key", defaultKey, help)
}

// explicit reports whether the named flag was given on the command line.
func explicit(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}

// load returns the key and a description of where it came from. The
// $FIMWATCH_KEY environment variable wins unless -key was given.
func (k *keyOpts) load(fs *flag.FlagSet) (*keys.Key, string, error) {
	if !explicit(fs, "key") {
		if v := os.Getenv(keys.EnvVar); v != "" {
			key, err := keys.FromEnv(v)
			return key, "$" + keys.EnvVar, err
		}
	}
	key, err := keys.Load(k.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, "", fmt.Errorf("no key at %s and $%s is not set (run 'fimwatch init' first)", k.path, keys.EnvVar)
	}
	return key, k.path, err
}

// loadBaseline verifies and loads the baseline; a failed verification is
// mapped to exit status 4.
func loadBaseline(path string, k *keys.Key) (*baseline.Baseline, *baseline.Info, error) {
	b, info, err := baseline.Load(path, k)
	if errors.Is(err, baseline.ErrSignature) {
		return nil, nil, exitError{code: exitTampered, msg: "REFUSED: " + err.Error()}
	}
	return b, info, err
}
