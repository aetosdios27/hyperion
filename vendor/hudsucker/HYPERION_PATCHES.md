# Vendored hudsucker 0.25.0 (Hyperion patches)

This is [hudsucker](https://github.com/omjadas/hudsucker) 0.25.0 (MIT OR Apache-2.0,
licenses alongside), wired in through `[patch.crates-io]` in the workspace `Cargo.toml`.
Only `src/`, the license files and README are kept. `Cargo.toml` is the published manifest
with its example, test, bench and dev-dependency sections removed. Every change is marked
`Hyperion patch` in the source, and the full diff against the published crate is in
`hyperion.patch`.

## Why

Upstream `process_connect` peeks the first bytes of an intercepted `CONNECT` tunnel and
only MITMs it if they look like TLS (`\x16\x03`) or `GET `. Anything else (plaintext
`POST`, SSH, arbitrary bytes, or a TLS hello whose first read returned fewer than 2 bytes)
is piped with `copy_bidirectional` to the CONNECT authority. That path never reaches the
`HttpHandler`, so Hyperion's policy, Freeze-and-Escalate and audit are all skipped. That
breaks Hyperion's fail-closed rule.

## Patches

1. **Full prefix read with a bound.** The 4-byte protocol prefix is read until full, EOF,
   or a 10 s timeout. Detection never runs on a partial read, and a silent client cannot
   hold the task forever.
2. **Any HTTP/1 method is served, not just `GET `.** A prefix shaped like an uppercase
   method token goes through `serve_stream`, so it reaches `handle_request`. hyper rejects
   it if it is not really HTTP.
3. **New `HttpHandler::should_tunnel_unknown` hook.** It is consulted before the blind
   tunnel and defaults to `true` (upstream behavior). Hyperion returns `false` and
   records a denied `CONNECT` audit row.

`should_intercept_connect` / `should_intercept_tls` returning `false` still tunnel as
upstream does; Hyperion never returns `false` from either.

## Upgrading

Download the new hudsucker release, copy its `src/` over this one, re-apply
`hyperion.patch` (`patch -p1` from this directory, fixing any rejects), and run the
`connect_tunnel_*` tests in `crates/hyperion-proxy/tests/https_mitm_e2e.rs`. Drop this
directory once an equivalent hook lands upstream.
