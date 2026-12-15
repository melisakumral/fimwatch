# Security policy

## Supported versions

Only the latest release receives fixes.

## Reporting a vulnerability

Please open a private security advisory on GitHub
(Security tab, "Report a vulnerability") instead of a public issue. Include
the version, the steps to reproduce and the impact you observed. You will get
a reply within a week.

## Design notes

- fimwatch is a defensive, read-only tool. It hashes files it is asked to
  watch and never modifies them. The `-demo` mode only writes inside a
  temporary directory it creates and removes on exit.
- Baselines are signed with HMAC-SHA256 or Ed25519. The signature covers the
  format, the algorithm and the exact payload bytes, so a baseline whose
  hashes, entries, roots or exclude patterns were edited is refused with
  exit status 4. The algorithm and key id must match the key supplied.
- Key files are created with mode 0600 (directories 0750) and refused on
  Unix-like systems when group or others can read them. The HMAC secret can
  also come from `$FIMWATCH_KEY` so it never touches the watched disk. With
  Ed25519, hosts that only verify need just the `.pub` file.
- Symbolic links are recorded with their target and never followed; device
  files, sockets and pipes are recorded but never opened.
- `fimwatch serve` listens on 127.0.0.1 by default and refuses any other
  address unless `-allow-remote` is given. Every API request needs the
  access token (header `X-Fimwatch-Token`, `Authorization: Bearer`, or the
  `token` query parameter used by the event stream), compared in constant
  time. Responses carry `Cache-Control: no-cache`, a restrictive
  Content-Security-Policy and `X-Frame-Options: DENY`.
- An attacker with root on the watched host can stop fimwatch or replace
  its binary. Keep the key, or at least the baseline and binary, on
  read-only or remote storage for the strongest guarantee.
