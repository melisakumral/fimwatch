# Architecture

fimwatch is one binary with four commands that share a small set of
internal packages. Everything is standard library Go.

```mermaid
flowchart LR
    subgraph disk[watched trees]
      R1[/etc/]
      R2[/usr/local/bin/]
    end
    R1 & R2 --> SC[scan<br/>walk, no symlink follow,<br/>streamed SHA-256, prefilter]
    SC --> BL[baseline<br/>model + signed envelope]
    K[keys<br/>HMAC-SHA256 / Ed25519<br/>0600 files, $FIMWATCH_KEY] --> BL
    BL --> DF[diff<br/>modified, deleted,<br/>added, perm]
    SC --> DF
    DF --> RP[report<br/>table, json, markdown]
    DF --> WT[watch<br/>periodic monitor]
    WT --> SV[server<br/>state, SSE, token guard]
    SV --> UI[embedded dashboard]
    DM[demo<br/>synthetic /etc + mutator] -.-> SC
```

## Packages

| Package | Role |
|---|---|
| `internal/scan` | Walks each root with `filepath.WalkDir` (Lstat semantics, so links are never followed), applies exclude globs, records type, size, mode, mtime and link targets, and hashes regular files through a pooled 64 KiB buffer. With `Options.Prev` it reuses the digest of any file whose size, mtime and mode are unchanged. |
| `internal/keys` | HMAC-SHA256 secrets and Ed25519 key pairs, a one-line text key format, 0600 file creation with `O_EXCL`, a permission check on load and `$FIMWATCH_KEY` decoding. |
| `internal/baseline` | The baseline document (roots, exclude patterns, sorted entries) and its signed envelope. The signature covers `format \n alg \n payload`; the payload is stored base64-encoded so the verified bytes are exactly the signed bytes. |
| `internal/diff` | Compares two entry maps and classifies changes. A file whose content and mode both changed yields two changes. Directory mtimes are ignored. |
| `internal/report` | Renders a check as an aligned table, JSON or Markdown, and formats watch events as log lines. |
| `internal/watch` | The monitor: one scan per interval or trigger. Events are differences from the previous scan; drift is the difference from the baseline. Every `FullEvery` scans it rehashes everything. |
| `internal/server` | HTTP API (`/api/state`, `/api/events`, `/api/scan`), server-sent events, constant-time token guard, loopback-only bind check and the embedded UI. |
| `internal/demo` | Builds a synthetic `/etc`-like tree in a temporary directory and mutates it: content edits, deletions, new files, permission changes, stealth edits that restore size and mtime, and reverts. |

## Why polling

The standard library has no portable change notification API (inotify,
kqueue and ReadDirectoryChangesW are all platform specific, and the usual
wrapper is a third-party module). fimwatch therefore polls, and keeps the
cost of a poll low:

1. **Metadata first.** A scan is a directory walk plus one `lstat` per
   entry. A regular file whose size, mtime and mode match the previous scan
   keeps its digest without being opened.
2. **Hash only suspects.** Files that fail the metadata comparison are read
   and hashed, streamed through a fixed buffer, so memory does not grow with
   file size.
3. **Periodic full rehash.** An attacker can write new content and then
   restore the old size and mtime with `touch -r`. Every `-full-every` scans
   (default 12) the monitor ignores the prefilter and reads every file. The
   demo includes such a stealth edit so the effect is visible.
4. **`check` reads everything** by default; `-fast` opts into the prefilter
   against the baseline when speed matters more than this guarantee.

Polling also survives cases that notification APIs miss: changes made while
fimwatch was not running, network file systems, and event queue overflows.

## Signed baseline format

```json
{
  "format": "fimwatch/baseline-v1",
  "alg": "ed25519",
  "key_id": "4447b74fb753c6b5",
  "payload": "<base64 of the baseline JSON>",
  "signature": "<base64>"
}
```

Verification rejects, with `ErrSignature` (exit status 4): unknown fields,
another format, an algorithm or key id that differs from the given key, bad
base64, a signature that does not verify, and a payload whose entries are not
in sorted order.
