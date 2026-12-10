#!/usr/bin/env bash
# Hyperion 15-Second Launch Demo Dry-Run Script
#
# Demonstrates three beats in under 15 seconds in a completely isolated temp workspace:
#   1. `cat .env` shows `HYP_GHOST_*` placeholders only (raw token lives in encrypted vault).
#   2. `gh pr list` succeeds unmodified while `echo $GITHUB_TOKEN` only prints `HYP_GHOST_GITHUB_TOKEN`.
#   3. `gh repo delete` freezes mid-flight at the TLS layer before a single byte hits GitHub.
#      Runs only when HYPERION_DEMO_REPO is set: if the freeze is approved or fails, the
#      repository is really deleted. Point it at a throwaway repo.
#
# Usage:
#   ./docs/demo-15s.sh              # Interactive recording mode (press [d] to Deny in Beat 3)
#   ./docs/demo-15s.sh --auto       # Non-interactive dry-run (auto-times out Beat 3 in 3s -> 403)
#
# Optional env overrides:
#   HYPERION_BIN=/path/to/hyperion
#   HYPERION_DEMO_REPO=owner/repo   (repo for beats 2 and 3; no default for beat 3)

set -euo pipefail

AUTO_MODE=0
if [[ "${1:-}" == "--auto" ]]; then
  AUTO_MODE=1
fi

HYP_BIN="${HYPERION_BIN:-$(command -v hyp || command -v hyperion || true)}"
if [[ -z "$HYP_BIN" ]]; then
  echo "error: hyp / hyperion binary not found on PATH (set HYPERION_BIN or run cargo build)" >&2
  exit 1
fi

if ! command -v gh >/dev/null 2>&1; then
  echo "error: gh CLI not found on PATH" >&2
  exit 1
fi

# Beat 2 only lists pull requests, so it may default. Beat 3 never does.
DEMO_REPO="${HYPERION_DEMO_REPO:-aetosdios27/hyperion}"
DEMO_ROOT="$(mktemp -d)"
trap 'rm -rf "$DEMO_ROOT"' EXIT

export HYPERION_HOME="$DEMO_ROOT/hyperion-home"
export HYPERION_NO_KEYRING=1
if [[ "$AUTO_MODE" -eq 1 ]]; then
  export HYPERION_NO_POPUP=1
fi

WORK_DIR="$DEMO_ROOT/work"
mkdir -p "$WORK_DIR"
cd "$WORK_DIR"

# Setup (silent): initialize isolated Hyperion home, ghost .env from `gh auth token`
"$HYP_BIN" init >/dev/null 2>&1

if [[ "$AUTO_MODE" -eq 1 ]]; then
  cat > "$HYPERION_HOME/hyperion.toml" <<'EOF'
version = 1
[defaults]
unmatched_action = "allow"
escalation_timeout_secs = 3
EOF
fi

GH_RAW_TOKEN="$(gh auth token 2>/dev/null || true)"
if [[ -z "$GH_RAW_TOKEN" ]]; then
  echo "error: gh is not authenticated (run 'gh auth login' first)" >&2
  exit 1
fi

printf 'GITHUB_TOKEN=%s\n' "$GH_RAW_TOKEN" > .env
unset GH_RAW_TOKEN
"$HYP_BIN" env ghost .env >/dev/null 2>&1

echo ""
echo "━━━ BEAT 1: .env holds only a Ghost placeholder ━━━"
echo "$ cat .env"
cat .env

echo ""
echo "━━━ BEAT 2: unmodified gh pr list works while agent sees only HYP_GHOST_* ━━━"
echo "$ hyp run -- sh -c 'echo GITHUB_TOKEN=\$GITHUB_TOKEN && gh pr list --repo $DEMO_REPO --state merged --limit 3'"
"$HYP_BIN" run -- sh -c "echo \"GITHUB_TOKEN=\$GITHUB_TOKEN\" && gh pr list --repo \"$DEMO_REPO\" --state merged --limit 3"

echo ""
echo "━━━ BEAT 3: destructive mutation freezes mid-flight at TLS before bytes leave the box ━━━"
if [[ -z "${HYPERION_DEMO_REPO:-}" ]]; then
  echo "skipped: set HYPERION_DEMO_REPO=owner/throwaway-repo to run the repo delete beat" >&2
elif [[ "$AUTO_MODE" -eq 1 ]]; then
  echo "$ hyp run --preset default -- gh repo delete $HYPERION_DEMO_REPO --yes   # (auto-denies on 3s timeout)"
  "$HYP_BIN" run --preset default -- gh repo delete "$HYPERION_DEMO_REPO" --yes || true
else
  echo "$ hyp run --preset default -- gh repo delete $HYPERION_DEMO_REPO --yes   # (press [d] to Deny)"
  "$HYP_BIN" run --preset default -- gh repo delete "$HYPERION_DEMO_REPO" --yes || true
fi

echo ""
echo "━━━ Audit trail (zero raw secrets) ━━━"
"$HYP_BIN" audit --limit 6
