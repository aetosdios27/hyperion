# Contributing to Hyperion

Hyperion follows a **PR-only, linear-history workflow** targeting `main`. Direct pushes and commits to `main` are blocked both locally and on GitHub.

## 1. One-Time Local Setup

Enable the repository's tracked git hooks after cloning:

```bash
git config core.hooksPath .githooks
```

This enables:
- **`.githooks/pre-commit`**: Blocks direct commits on `main`, rejects staged secret, certificate, SQLite, or internal doc files, and runs `cargo fmt --all -- --check` when `.rs` files are staged (once `Cargo.toml` exists).
- **`.githooks/pre-push`**: Blocks direct pushes to `refs/heads/main`.

## 2. Branching & Pull Requests

1. Branch from an up-to-date `main`:
   ```bash
   git checkout main && git pull --ff-only
   git checkout -b feat/short-slug
   ```
   Use descriptive prefixes matching your work: `feat/`, `fix/`, `chore/`, `docs/`, `refactor/`, `test/`, `perf/`, `ci/`.
2. **PR Title Format (Conventional Commits):**
   Because `main` enforces **squash-only merges** using the PR title as the commit subject, every PR title must follow:
   ```text
   <type>(<optional-scope>): <description>
   ```
   Examples: `feat(proxy): freeze matched POST requests`, `fix(vault): zeroize secret buffer on drop`, `chore(ci): cache bun dependencies`.
   Allowed types: `feat`, `fix`, `chore`, `docs`, `refactor`, `test`, `perf`, `ci`, `build`, `style`, `revert`.
3. Keep PRs small and vertical. Complete the checklist in `.github/PULL_REQUEST_TEMPLATE.md`, ensure the `ci` status check is green, and resolve all review threads before merging.

## 3. Pre-PR Verification

Run these checks locally before opening or updating a PR (once the workspace and UI exist):

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cd ui && bun install && bun run build
```

## 4. Engineering & Security Bar

Read [`SECURITY.md`](./SECURITY.md) before making architectural or security-sensitive changes. All contributions must meet these engineering standards:

- **Fail closed:** Policy evaluation errors, unresolvable placeholders, or dropped/timed-out escalations must deny the request. Never fail open.
- **Zero secret logging or persistence:** Never emit real secret values in logs, error messages, SQLite audit rows, or child environment variables. Record only placeholder names (e.g., `HYP_GHOST_OPENAI`) or redacted hashes, and zeroize secret buffers where practical.
- **Memory safety & error discipline:** Enforce `#![forbid(unsafe_code)]` across workspace crates. Do not use `.unwrap()` or `.expect()` in `hyperion-core` or `hyperion-proxy` request-handling paths—return typed errors (`thiserror` in library crates, `anyhow` only in `hyperion-cli`).
- **Bounded resources:** Cap request/response body buffering, escalation timeouts, pending queues, and WebSocket broadcast channels to prevent OOMs and deadlocks.
- **Failure-path tests:** Every proxy handler and policy rule change must include tests for malformed inputs, missing secrets, timeouts, and denied escalations.
