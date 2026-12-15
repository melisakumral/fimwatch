package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/melisakumral/fimwatch/internal/baseline"
	"github.com/melisakumral/fimwatch/internal/demo"
	"github.com/melisakumral/fimwatch/internal/keys"
	"github.com/melisakumral/fimwatch/internal/logging"
	"github.com/melisakumral/fimwatch/internal/scan"
	"github.com/melisakumral/fimwatch/internal/server"
	"github.com/melisakumral/fimwatch/internal/watch"
)

func init() {
	register(command{
		name:    "serve",
		usage:   "serve [flags]",
		summary: "open the live dashboard on 127.0.0.1 (-demo for a synthetic tree)",
		run:     runServe,
	})
}

// serveListening is called with the listener address once serving starts.
var serveListening = func(string) {}

func runServe(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("serve", stderr)
	path := fs.String("b", defaultBaseline, "baseline file")
	var k keyOpts
	k.bind(fs, "key file, or the .pub file of an Ed25519 key (default: $"+keys.EnvVar+" if set)")
	var w watchOpts
	w.bind(fs)
	addr := fs.String("addr", "127.0.0.1:7979", "listen address")
	token := fs.String("token", os.Getenv("FIMWATCH_TOKEN"), "access token (default: $FIMWATCH_TOKEN, else random and printed at start)")
	allowRemote := fs.Bool("allow-remote", false, "allow listening on a non-loopback address")
	demoMode := fs.Bool("demo", false, "watch a synthetic /etc-like tree in a temporary directory that changes on its own")
	demoEvery := fs.Duration("demo-every", 4*time.Second, "average time between demo changes")
	level := fs.String("log-level", "info", "log level: debug, info, warn, error")
	asJSON := fs.Bool("log-json", false, "write logs as JSON")
	if _, err := parseArgs(fs, args); err != nil {
		return err
	}
	log, err := logging.New(stderr, *level, *asJSON)
	if err != nil {
		return err
	}
	if err := server.CheckBind(*addr, *allowRemote); err != nil {
		return err
	}
	ctx, stop := runCtx()
	defer stop()

	cfg := server.Config{Addr: *addr, Token: *token, AllowRemote: *allowRemote, Version: version, Logger: log}
	var mut *demo.Mutator
	if *demoMode {
		if !explicit(fs, "interval") {
			w.interval = 2 * time.Second
		}
		if !explicit(fs, "full-every") {
			w.fullEvery = 5
		}
		tmp, err := os.MkdirTemp("", "fimwatch-demo-")
		if err != nil {
			return err
		}
		defer func() { _ = os.RemoveAll(tmp) }()
		root, err := demo.Build(tmp)
		if err != nil {
			return err
		}
		roots, err := scan.Roots([]string{root})
		if err != nil {
			return err
		}
		key, err := keys.Generate(keys.HMAC)
		if err != nil {
			return err
		}
		snap := scan.Scan(roots, scan.Options{})
		b := baseline.New(roots, nil, snap, time.Now())
		// Round-trip through the signed envelope so the demo exercises
		// exactly the verification path a real baseline takes.
		data, err := baseline.Marshal(b, key)
		if err != nil {
			return err
		}
		b, info, err := baseline.Unmarshal(data, key)
		if err != nil {
			return err
		}
		cfg.Baseline, cfg.Info = b, info
		cfg.BaselinePath, cfg.KeySource = "in memory (demo)", "ephemeral demo key"
		cfg.DisplayRoots = map[string]string{roots[0].Label: "/etc (synthetic demo tree)"}
		cfg.Demo = true
		mut = demo.NewMutator(root, uint64(time.Now().UnixNano())) // #nosec G115 -- a seed, sign does not matter
		if _, err := mut.Seed(5); err != nil {
			return err
		}
	} else {
		key, source, err := k.load(fs)
		if err != nil {
			return err
		}
		b, info, err := loadBaseline(*path, key)
		if err != nil {
			return err
		}
		cfg.Baseline, cfg.Info, cfg.BaselinePath, cfg.KeySource = b, info, *path, source
	}
	mon, err := watch.New(watch.Config{Baseline: cfg.Baseline, Interval: w.interval, FullEvery: w.fullEvery, Logger: log})
	if err != nil {
		return err
	}
	cfg.Monitor = mon
	srv, err := server.New(cfg)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	if mut != nil {
		go mut.Run(ctx, *demoEvery, func(a demo.Action, err error) {
			if err != nil {
				log.Warn("demo change failed", "err", err)
				return
			}
			log.Debug("demo change", "kind", a.Kind, "path", a.Path, "note", a.Note)
		})
	}
	url := fmt.Sprintf("http://%s/?token=%s#/overview", ln.Addr(), srv.Token())
	_, _ = fmt.Fprintf(stdout, "fimwatch dashboard: %s\n", url)
	log.Info("serving", "addr", ln.Addr().String(), "demo", cfg.Demo, "interval", w.interval)
	serveListening(ln.Addr().String())
	return srv.Serve(ctx, ln)
}
