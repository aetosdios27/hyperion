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

4. **New `HttpHandler::should_reject_tls` hook.** It is consulted with the parsed
   ClientHello before `should_intercept_tls` and defaults to `false`. When it returns
   `true` the connection is closed: no MITM, no tunnel. Hyperion uses it to refuse a
   ClientHello whose SNI disagrees with the CONNECT authority.
5. **Leaf certificate TTL is 30 days** instead of 365.
6. **Request URIs are logged with userinfo redacted** (`<redacted>@host`).
7. **Upgraded tasks are tracked by graceful shutdown.** CONNECT tunnels and WebSocket
   forwarders are spawned under the connection's `tokio_graceful` guard (`spawn_guarded`)
   and cancelled on shutdown, so `Proxy::start` returns only after none of them can still
   forward traffic. Upstream spawns them detached.
8. **WebSocket handshake results and request extensions reach the handlers.** The proxy
   negotiates upstream before replying with `101` and passes the selected subprotocol through.
   Hyper reads failed upgrade responses to completion under the handshake timeout and the
   response byte cap. `HttpHandler::handle_websocket_rejection` processes these responses
   before forwarding. `HttpHandler::handle_websocket_status` audits successful upgrades
   and protocol errors. Upstream connection errors go to `HttpHandler::handle_error` so
   a denied destination keeps its HTTP status and audit decision.
   `WebSocketHandler::with_upgrade_extensions` receives connection-local state for message
   redaction. The frame relay declines WebSocket extensions, including payload compression.
   The upstream handshake and frame I/O suppress tracing because Tungstenite can log raw
   headers and payloads. WebSocket request and forwarding spans log the scheme, authority
   and path, with userinfo and the query omitted.
9. **WebSocket handshake validation and hop-by-hop header removal.** The outbound upgrade
   strips headers nominated by any `Connection` value and other hop-by-hop headers before
   writing canonical upgrade headers. The downstream key must decode from a single
   `Sec-WebSocket-Key` header to 16 bytes before the proxy connects upstream.
10. **WebSocket message and frame limits.** Both directions use Hyperion’s corresponding
    request or response body cap. An incoming frame or message that exceeds the limit, or a
    scrubbed message that grows beyond it, closes the relay with code `1009`.
11. **New `HttpHandler::allow_connection` hook.** The TCP accept loop consults it before
    handing the stream to hyper. Hyperion uses the socket peer address to enforce the
    configured source CIDR allowlist.

`should_intercept_connect` returning `false` still tunnels as upstream does. Hyperion
returns `false` from `should_intercept_tls` only for SNI-selective splicing, after
`should_reject_tls` has confirmed the SNI matches the CONNECT authority.

## Upgrading

Download the new hudsucker release, copy its `src/` over this one, re-apply
`hyperion.patch` (`patch -p1` from this directory, fixing any rejects), and run the
`connect_tunnel_*` tests in `crates/hyperion-proxy/tests/https_mitm_e2e.rs` and the
`v05_websocket_ghost_e2e` suite. Drop this directory once equivalent hooks land upstream.
