# Contributing

Thanks for taking the time to improve fimwatch.

## Development

fimwatch uses only the Go standard library. You need Go 1.25 or newer and,
for linting, golangci-lint v2.

```sh
make fmt vet lint test   # or the individual go commands
make demo                # dashboard on a synthetic tree, token "demo"
```

The dashboard lives in `internal/server/ui` as plain HTML, CSS and
JavaScript. There is no build step: edit, rebuild the binary, reload.

## Guidelines

- Keep commits small and focused; use Conventional Commit messages
  (`feat(scan): ...`, `fix(ui): ...`, `test(diff): ...`).
- Add a test with every behaviour change.
- Windows exposes only the read-only bit of a file mode. Tests that depend
  on other permission bits must skip on Windows; CI runs the full suite on
  Linux.
- Anything that changes the baseline format must bump `baseline.Format` and
  keep old baselines failing closed, never silently accepted.
- Do not add third-party dependencies.
