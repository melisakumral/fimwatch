<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/wordmark-dark.svg">
    <img src="docs/assets/wordmark-light.svg" alt="fimwatch" width="320">
  </picture>
</p>

<p align="center">File integrity monitoring with a signed baseline: know the moment an important file is modified, deleted, added or given new permissions.</p>

<p align="center">
  <a href="https://github.com/melisakumral/fimwatch/actions/workflows/ci.yml"><img src="https://github.com/melisakumral/fimwatch/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/melisakumral/fimwatch/actions/workflows/codeql.yml"><img src="https://github.com/melisakumral/fimwatch/actions/workflows/codeql.yml/badge.svg" alt="CodeQL"></a>
  <img src="https://img.shields.io/badge/go-1.25-00ADD8" alt="Go 1.25">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license"></a>
</p>

## What it does

When someone breaks into a server they usually change files that matter or
leave new ones behind: `PermitRootLogin yes` in `sshd_config`, a second
uid 0 account in `passwd`, a cron job that pipes a script into `sh`, an
`ld.so.preload` entry, a world-readable `shadow`. fimwatch works like a
motion sensor for those directories.

- `init` walks the directories you name and records, for every entry, its
  type, size, permission bits (including setuid, setgid and sticky),
  modification time, symlink target and a SHA-256 of the content. The
  result is a **baseline**, signed with HMAC-SHA256 or Ed25519.
- `check` verifies the signature, rescans and reports every entry that was
  **modified**, **deleted**, **added** or had its **permissions** changed, as
  a table, JSON or Markdown. It exits non-zero on drift, so it drops straight
  into cron or CI. A baseline that was edited on disk is refused.
- `watch` keeps scanning and prints each change as it happens.
- `serve` opens a local dashboard with a live radar view of the trees: a
  changed file glows in the colour of its change kind and pulses rings out
  to the root.

Exclusions are glob patterns (`*.swp`, `var/log/**`). Symlinks are recorded
and never followed. Large files are hashed as a stream through a fixed
64 KiB buffer.

## Architecture

```mermaid
flowchart LR
    T[(watched trees)] --> SC[scan<br/>walk, hash, prefilter]
    K[keys<br/>HMAC / Ed25519] --> BL[baseline<br/>signed envelope]
    SC --> BL
    BL --> DF[diff<br/>modified, deleted,<br/>added, perm]
    SC --> DF
    DF --> RP[report<br/>table, json, markdown]
    DF --> WT[watch<br/>periodic monitor]
    WT --> SV[server<br/>API, SSE, token]
    SV --> UI[embedded dashboard]
```

Standard library only; the dashboard is embedded with `go:embed`. See
[docs/architecture.md](docs/architecture.md) for package details and the
baseline format.

### Design decision: efficient polling instead of notifications

The Go standard library has no file change notification API; inotify,
kqueue and ReadDirectoryChangesW are platform specific and normally pulled
in through a third-party module. fimwatch polls instead, and makes each poll
cheap:

1. Every scan walks the trees and `lstat`s each entry. A file whose size,
   mtime and mode match the previous scan keeps its digest unread.
2. Only files that fail that comparison are opened and hashed.
3. Every `-full-every` scans (default 12) all files are rehashed, which
   catches an edit that restored the original size and mtime (`touch -r`).
4. `check` hashes everything by default; `-fast` trusts metadata against
   the baseline when you prefer speed.

The interval is configurable (`-interval`, default 5s, minimum 200ms).
Polling also sees changes made while fimwatch was stopped, works on network
file systems and cannot lose events to a full notification queue.

## Screenshots

All screenshots show the built-in demo (`fimwatch serve -demo`): a synthetic
`/etc`-like tree in a temporary directory that changes on its own. No real
system files are shown.

| Overview | Live tree |
|---|---|
| ![Overview](docs/screenshots/overview.png) | ![Live tree](docs/screenshots/live-tree.png) |

| Changes | Baselines |
|---|---|
| ![Changes](docs/screenshots/changes.png) | ![Baselines](docs/screenshots/baselines.png) |

| Settings | About |
|---|---|
| ![Settings](docs/screenshots/settings.png) | ![About](docs/screenshots/about.png) |

## Install

```sh
go install github.com/melisakumral/fimwatch/cmd/fimwatch@latest
```

or download a binary for Linux, macOS or Windows (amd64, arm64) from the
[releases](https://github.com/melisakumral/fimwatch/releases) page, with
`checksums.txt` alongside.

## Usage

```sh
# 1. On a known-good system: fingerprint the trees and sign the baseline.
#    A missing key is created with mode 0600; Ed25519 also writes a .pub file.
fimwatch init -alg ed25519 -key /root/fimwatch.key -b /var/lib/fimwatch/baseline \
  -exclude '*.swp' -exclude 'ssl/private/**' /etc /usr/local/bin

# 2. Later, from cron or CI. The public key is enough to verify.
fimwatch check -b /var/lib/fimwatch/baseline -key /root/fimwatch.key.pub
fimwatch check -b /var/lib/fimwatch/baseline -key /root/fimwatch.key.pub -format json
fimwatch check -b /var/lib/fimwatch/baseline -key /root/fimwatch.key.pub -format markdown >> report.md

# 3. Live: one line per change, or one JSON object per line.
fimwatch watch -b /var/lib/fimwatch/baseline -key /root/fimwatch.key.pub -interval 2s
fimwatch watch -b /var/lib/fimwatch/baseline -key /root/fimwatch.key.pub -format json

# 4. Dashboard on http://127.0.0.1:7979 (token printed at start).
fimwatch serve -b /var/lib/fimwatch/baseline -key /root/fimwatch.key.pub

# Try it without touching anything real:
fimwatch serve -demo
```

Example `check` output:

```
baseline  /var/lib/fimwatch/baseline (ed25519, key 4447b74fb753c6b5, taken 2026-12-01T09:00:00Z)
roots     /etc, /usr/local/bin
scanned   1412 entries (1203 files, 205 dirs, 4 symlinks), 1203 hashed (18.2 MiB), 0 reused, 3 excluded, 190ms

KIND      TYPE  PATH                 DETAIL
ADDED     file  etc/cron.d/.sync     new file, 26 B, mode 0644
MODIFIED  file  etc/ssh/sshd_config  sha256 1351f88be9ee -> 2b52ec46b36c, size 96 -> 116 B
PERM      file  etc/shadow           mode 0640 -> 0644

3 changes: 1 modified, 0 deleted, 1 added, 1 perm
```

### Keys

| Option | How |
|---|---|
| HMAC-SHA256 file | `-alg hmac-sha256` (default); the key file is created with mode 0600 and refused if group or others can read it. |
| HMAC-SHA256 from the environment | `FIMWATCH_KEY=<hex or base64, at least 32 bytes>`; used when `-key` is not given, so the secret never has to be on the watched disk. |
| Ed25519 | `-alg ed25519`; sign with the private key once, verify everywhere with `fimwatch.key.pub`. |

The signature covers the format, the algorithm and the exact payload bytes,
including the roots and exclude patterns. Editing any of them, swapping the
algorithm or using another key makes `check`, `watch` and `serve` refuse the
baseline.

### Exit status

| Code | Meaning |
|---|---|
| 0 | every fingerprint matches the baseline |
| 1 | error, or some paths could not be read |
| 2 | usage error |
| 3 | changes found |
| 4 | the baseline failed signature verification and was refused |

### Platform notes

Windows exposes only the read-only bit of a file mode, so permission
changes there are limited to that bit; content, deletion and addition
checks are the same on every platform. The test suite skips the
permission-bit cases on Windows and runs them in full on Linux in CI.

### Container

```sh
FIMWATCH_TOKEN=change-me docker compose -f deploy/docker-compose.yml up --build
# open http://127.0.0.1:7979/?token=change-me   (demo tree)
```

## Security note

fimwatch is a defensive, read-only tool: it never modifies the files it
watches, and `-demo` writes only to a temporary directory it removes on
exit. The dashboard binds to 127.0.0.1 and refuses other addresses unless
`-allow-remote` is passed; every API call needs the access token, compared
in constant time. An intruder with root can stop any local monitor, so keep
the key off the host (Ed25519 public key or `$FIMWATCH_KEY`) and store the
baseline on read-only or remote media where you can. See
[SECURITY.md](SECURITY.md).

## License

MIT, Copyright (c) 2026 Melisa. See [LICENSE](LICENSE).
