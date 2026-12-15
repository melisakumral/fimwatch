// Command fimwatch records SHA-256 fingerprints of important directories in
// a signed baseline and reports every file that is later modified,
// deleted, added or given new permissions.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

// Exit statuses, documented in the README for cron and CI use.
const (
	exitOK       = 0
	exitFailure  = 1
	exitUsage    = 2
	exitChanges  = 3 // check found drift from the baseline
	exitTampered = 4 // the baseline failed signature verification
)

type command struct {
	name    string
	usage   string
	summary string
	run     func(args []string, stdout, stderr io.Writer) error
}

var commands = map[string]command{}

func register(c command) { commands[c.name] = c }

// exitError carries a specific exit status out of a command; msg, when
// set, is printed to stderr.
type exitError struct {
	code int
	msg  string
}

func (e exitError) Error() string {
	if e.msg != "" {
		return e.msg
	}
	return fmt.Sprintf("exit status %d", e.code)
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "-help" || args[0] == "--help" || args[0] == "help" {
		usage(stdout)
		return exitOK
	}
	if args[0] == "version" || args[0] == "-version" || args[0] == "--version" {
		_, _ = fmt.Fprintln(stdout, "fimwatch", version)
		return exitOK
	}
	c, ok := commands[args[0]]
	if !ok {
		_, _ = fmt.Fprintf(stderr, "fimwatch: unknown command %q\n\n", args[0])
		usage(stderr)
		return exitUsage
	}
	err := c.run(args[1:], stdout, stderr)
	var ee exitError
	switch {
	case err == nil:
		return exitOK
	case errors.Is(err, flag.ErrHelp):
		return exitOK
	case errors.As(err, &ee):
		if ee.msg != "" {
			_, _ = fmt.Fprintf(stderr, "fimwatch %s: %s\n", c.name, ee.msg)
		}
		return ee.code
	}
	_, _ = fmt.Fprintf(stderr, "fimwatch %s: %v\n", c.name, err)
	return exitFailure
}

func usage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "fimwatch - file integrity monitoring with a signed baseline")
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintln(w, "Usage:")
	names := make([]string, 0, len(commands))
	for n := range commands {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		_, _ = fmt.Fprintf(w, "  fimwatch %-36s %s\n", commands[n].usage, commands[n].summary)
	}
	_, _ = fmt.Fprintf(w, "  fimwatch %-36s %s\n", "version", "print the version")
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintln(w, "Exit status: 0 clean, 1 error, 2 usage, 3 changes found, 4 baseline signature invalid.")
	_, _ = fmt.Fprintln(w, "Run 'fimwatch <command> -h' for the flags of a command.")
}
