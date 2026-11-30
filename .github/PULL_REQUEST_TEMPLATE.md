## Summary

<!-- Describe what this PR changes and why. -->

Closes #

## Changes

-

## Security & Invariant Checklist

- [ ] No real secret values are logged, persisted in SQLite audit rows, exposed in error messages, or injected into child env vars
- [ ] Fail-closed behavior is preserved on policy errors, missing secrets, dropped channels, and timeouts
- [ ] No `.unwrap()` or `.expect()` in `hyperion-core` or `hyperion-proxy` request-handling paths
- [ ] Buffers, escalation timeouts, and broadcast channels are bounded
- [ ] Failure paths (malformed inputs, missing secrets, timeouts, denied escalations) are tested

## Verification

- [ ] `cargo fmt --all -- --check` (when Rust workspace is present)
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` (when Rust workspace is present)
- [ ] `cargo test --workspace` (when Rust workspace is present)
- [ ] `cd ui && bun install && bun run build` (when `ui/` is present)
