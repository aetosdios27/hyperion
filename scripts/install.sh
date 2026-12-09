#!/usr/bin/env sh
set -eu

REPO="aetosdios27/hyperion"
INSTALL_DIR="${HYPERION_INSTALL_DIR:-$HOME/.local/bin}"

fail() {
  echo "error: $*" >&2
  exit 1
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || fail "required command not found: $1"
}

detect_target() {
  os="$(uname -s)"
  arch="$(uname -m)"

  case "$os" in
    Linux)  os_target="unknown-linux-gnu" ;;
    Darwin) os_target="apple-darwin" ;;
    *)      fail "unsupported operating system: $os" ;;
  esac

  case "$arch" in
    x86_64|amd64)   arch_target="x86_64" ;;
    aarch64|arm64)  arch_target="aarch64" ;;
    *)              fail "unsupported architecture: $arch" ;;
  esac

  printf '%s-%s\n' "$arch_target" "$os_target"
}

resolve_version() {
  if [ -n "${HYPERION_VERSION:-}" ]; then
    case "$HYPERION_VERSION" in
      v*) printf '%s\n' "$HYPERION_VERSION" ;;
      *)  printf 'v%s\n' "$HYPERION_VERSION" ;;
    esac
    return
  fi

  latest="$(
    curl -fsSL -H "Accept: application/vnd.github+json" \
      "https://api.github.com/repos/${REPO}/releases/latest" \
      | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
      | head -n 1
  )"

  [ -n "$latest" ] || fail "could not determine latest release version from GitHub API"
  printf '%s\n' "$latest"
}

sha256_file() {
  file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{ print $1 }'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{ print $1 }'
  else
    fail "neither sha256sum nor shasum is installed; cannot verify checksum"
  fi
}

verify_provenance() {
  archive_path="$1"
  require_provenance="${HYPERION_REQUIRE_PROVENANCE:-0}"

  if command -v gh >/dev/null 2>&1 && gh attestation --help >/dev/null 2>&1; then
    echo "Verifying GitHub SLSA build provenance for ${archive}..."
    if gh attestation verify "$archive_path" --repo "$REPO" \
      --signer-workflow "${REPO}/.github/workflows/release.yml"; then
      echo "Verified SLSA build provenance for ${archive} via gh attestation."
    else
      fail "SLSA provenance verification failed for ${archive}"
    fi
  elif [ "$require_provenance" = "1" ]; then
    fail "HYPERION_REQUIRE_PROVENANCE=1 is set, but 'gh' CLI with 'gh attestation' support is not installed"
  else
    echo "Note: 'gh' CLI (with 'gh attestation' support) not found; skipping SLSA provenance verification (SHA-256 verified)."
    echo "      Install GitHub CLI ('gh') and set HYPERION_REQUIRE_PROVENANCE=1 to require provenance verification."
  fi
}

main() {
  need_cmd curl
  need_cmd tar
  need_cmd awk
  need_cmd sed

  target="$(detect_target)"
  version="$(resolve_version)"
  archive="hyperion-${version}-${target}.tar.gz"
  base_url="https://github.com/${REPO}/releases/download/${version}"

  tmpdir="$(mktemp -d)"
  trap 'rm -rf "$tmpdir"' EXIT INT TERM

  echo "Downloading Hyperion ${version} (${target})..."
  curl -fsSL "${base_url}/${archive}" -o "${tmpdir}/${archive}"
  curl -fsSL "${base_url}/SHA256SUMS.txt" -o "${tmpdir}/SHA256SUMS.txt"

  expected_sha="$(
    awk -v file="$archive" '$2 == file || $2 == "*" file { print $1; exit }' \
      "${tmpdir}/SHA256SUMS.txt"
  )"
  [ -n "$expected_sha" ] || fail "checksum entry for ${archive} not found in SHA256SUMS.txt"

  actual_sha="$(sha256_file "${tmpdir}/${archive}")"
  if [ "$actual_sha" != "$expected_sha" ]; then
    fail "SHA-256 checksum mismatch for ${archive} (expected ${expected_sha}, got ${actual_sha})"
  fi

  verify_provenance "${tmpdir}/${archive}"

  tar -xzf "${tmpdir}/${archive}" -C "$tmpdir" hyperion
  mkdir -p "$INSTALL_DIR"
  staged="$(mktemp "${INSTALL_DIR}/.hyperion.tmp.XXXXXX")"
  trap 'rm -rf "$tmpdir" "${staged:-}"' EXIT INT TERM
  cp "${tmpdir}/hyperion" "$staged"
  chmod 0755 "$staged"
  mv -f "$staged" "${INSTALL_DIR}/hyperion"
  staged=""
  if [ ! -e "${INSTALL_DIR}/hyp" ] || [ -L "${INSTALL_DIR}/hyp" ]; then
    ln -sf hyperion "${INSTALL_DIR}/hyp"
  fi

  echo "Installed hyperion ${version} to ${INSTALL_DIR}/hyperion (alias: hyp)"

  case ":${PATH:-}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
      echo ""
      echo "Add ${INSTALL_DIR} to your PATH to run 'hyperion' from anywhere:"
      echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
      ;;
  esac

  echo ""
  echo "Installation complete! Get started with:"
  echo "  hyp init && hyp doctor"
  echo "  hyp <your-agent>   # e.g. hyp codex, hyp opencode, hyp claude, hyp python agent.py"
}

main "$@"
