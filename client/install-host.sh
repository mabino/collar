#!/usr/bin/env sh
# Self-contained Collar headless terminal host bootstrapper.
# Installs a pinned, SHA-256-verified private Node.js runtime and collar.mjs
# under $COLLAR_HOME (default: ~/.local/share/collar) with no system packages
# or global PATH changes, then delegates to `collar.mjs install-host`.
set -eu

NODE_VERSION="v22.24.0"
# Official SHA-256 checksums from https://nodejs.org/dist/v22.24.0/SHASUMS256.txt
SHA_LINUX_X64="041b90ba23e6cdf953295aa9eb437e4eba1e161eb492d52b63c1860ae428a463"
SHA_LINUX_ARM64="c43161714546e5d65752727747aa2cec49248b03429bc26d406a8c1b097cee85"
SHA_DARWIN_ARM64="3c50870c74752340f1413be9b5005f1b1d71dbbe8e1a890a9425568614a75b5b"
SHA_DARWIN_X64="c31d8e8e0312aa534472f9bbc08745cc00df11ec32038a29a52c34a486478741"

EMBEDDED_CLIENT_SHA256="{{CLIENT_SHA256}}"
case "$EMBEDDED_CLIENT_SHA256" in
  "{{"*"}}") EMBEDDED_CLIENT_SHA256="" ;;
esac
EXPECTED_CLIENT_SHA256="${COLLAR_CLIENT_SHA256-$EMBEDDED_CLIENT_SHA256}"

DRY_RUN=0
if [ "${1:-}" = "--dry-run" ]; then
  DRY_RUN=1
  shift
fi

if [ "$#" -lt 1 ] || [ -z "${1:-}" ]; then
  echo "Usage: sh install-host.sh [--dry-run] \"<room-or-invite-link>\" [--name <name>] [--runtime auto|container|apptainer|docker|podman|native|menu] [--tmux <session> | --no-tmux] [--rw] [--osc-notify] [--agent [<agent-invite-link>]]" >&2
  exit 1
fi

# An unrendered source installer requires an independently supplied pin.
case "$EXPECTED_CLIENT_SHA256" in
  *[!0-9a-f]*)
    echo "Error: COLLAR_CLIENT_SHA256 must be lowercase hexadecimal." >&2
    exit 1
    ;;
esac
if [ "${#EXPECTED_CLIENT_SHA256}" -ne 64 ]; then
  echo "Error: supply COLLAR_CLIENT_SHA256 or use a verified installer with an embedded client digest." >&2
  exit 1
fi

ROOM_URL="$1"
COLLAR_HOME="${COLLAR_HOME:-$HOME/.local/share/collar}"
NODE_DIR="$COLLAR_HOME/node"
NODE_BIN="${COLLAR_NODE_BIN:-$NODE_DIR/bin/node}"
CLIENT_PATH="$COLLAR_HOME/collar.mjs"

# Derive Collar origin (+ optional base path) from room URL (<origin>/r/<roomId>#...).
DERIVED_ORIGIN="$(printf '%s' "$ROOM_URL" | sed -E 's|#.*$||; s|/r/[^/]+$||')"
ORIGIN="${COLLAR_ORIGIN:-$DERIVED_ORIGIN}"
case "$ORIGIN" in
  http://*|https://*) ;;
  *)
    echo "Error: could not derive Collar server origin from room URL." >&2
    exit 1
    ;;
esac

UNAME_S="$(uname -s)"
UNAME_M="$(uname -m)"
case "$UNAME_S" in
  Linux)  OS_TAG="linux" ;;
  Darwin) OS_TAG="darwin" ;;
  *)
    echo "Error: unsupported OS '$UNAME_S' (supported: Linux, macOS)." >&2
    exit 1
    ;;
esac

case "$UNAME_M" in
  x86_64|amd64)  ARCH_TAG="x64" ;;
  aarch64|arm64) ARCH_TAG="arm64" ;;
  *)
    echo "Error: unsupported architecture '$UNAME_M' (supported: x64, arm64)." >&2
    exit 1
    ;;
esac

case "${OS_TAG}-${ARCH_TAG}" in
  linux-x64)    PINNED_NODE_SHA256="$SHA_LINUX_X64" ;;
  linux-arm64)  PINNED_NODE_SHA256="$SHA_LINUX_ARM64" ;;
  darwin-arm64) PINNED_NODE_SHA256="$SHA_DARWIN_ARM64" ;;
  darwin-x64)   PINNED_NODE_SHA256="$SHA_DARWIN_X64" ;;
  *)
    echo "Error: no pinned Node.js binary for ${OS_TAG}-${ARCH_TAG}." >&2
    exit 1
    ;;
esac

NODE_TARBALL_URL="${COLLAR_NODE_TARBALL_URL:-https://nodejs.org/dist/${NODE_VERSION}/node-${NODE_VERSION}-${OS_TAG}-${ARCH_TAG}.tar.gz}"
NODE_EXPECTED_SHA256="${COLLAR_NODE_SHA256:-$PINNED_NODE_SHA256}"

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo "Error: sha256sum or shasum is required to verify downloads." >&2
    exit 1
  fi
}

verify_sha256() {
  _file="$1"
  _expected="$2"
  _label="$3"
  _actual="$(sha256_file "$_file")"
  if [ "$_actual" != "$_expected" ]; then
    echo "Error: $_label checksum mismatch (expected $_expected, got $_actual)." >&2
    exit 1
  fi
}

if [ "$DRY_RUN" = "1" ]; then
  echo "[dry-run] COLLAR_HOME=$COLLAR_HOME"
  echo "[dry-run] Platform=${OS_TAG}-${ARCH_TAG} Node=${NODE_VERSION}"
  echo "[dry-run] Node tarball: $NODE_TARBALL_URL (sha256=$NODE_EXPECTED_SHA256)"
  echo "[dry-run] Client URL: ${ORIGIN}/collar.mjs (sha256=$EXPECTED_CLIENT_SHA256)"
  echo "[dry-run] Would run: $NODE_BIN $CLIENT_PATH install-host <room-url> (plus $(( $# - 1 )) extra arg(s))"
  exit 0
fi

TMP_DIR="$(mktemp -d)"
STAGE_NODE_DIR=""
cleanup() {
  rm -rf "$TMP_DIR"
  if [ -n "$STAGE_NODE_DIR" ]; then
    rm -rf "$STAGE_NODE_DIR"
  fi
}
trap cleanup EXIT INT TERM

mkdir -p "$COLLAR_HOME"

# 1. Install private Node.js runtime into $COLLAR_HOME/node if not already installed at the pinned version.
NEED_NODE=1
if [ -n "${COLLAR_NODE_BIN:-}" ]; then
  if [ ! -x "$NODE_BIN" ]; then
    echo "Error: COLLAR_NODE_BIN '$NODE_BIN' is not executable." >&2
    exit 1
  fi
  NEED_NODE=0
elif [ -x "$NODE_BIN" ]; then
  INSTALLED_VER="$("$NODE_BIN" -v 2>/dev/null || true)"
  if [ "$INSTALLED_VER" = "$NODE_VERSION" ]; then
    NEED_NODE=0
  fi
fi

if [ "$NEED_NODE" = "1" ]; then
  echo "Installing private Node.js ${NODE_VERSION} (${OS_TAG}-${ARCH_TAG}) into ${NODE_DIR}..."
  NODE_TGZ="$TMP_DIR/node.tar.gz"
  curl -fsSL "$NODE_TARBALL_URL" -o "$NODE_TGZ"
  verify_sha256 "$NODE_TGZ" "$NODE_EXPECTED_SHA256" "Node.js ${NODE_VERSION}"
  STAGE_NODE_DIR="$COLLAR_HOME/.node.tmp.$$"
  rm -rf "$STAGE_NODE_DIR"
  mkdir -p "$STAGE_NODE_DIR"
  tar -xzf "$NODE_TGZ" -C "$STAGE_NODE_DIR" --strip-components=1
  if [ ! -x "$STAGE_NODE_DIR/bin/node" ]; then
    echo "Error: extracted Node.js archive is missing bin/node." >&2
    exit 1
  fi
  rm -rf "$NODE_DIR"
  mv "$STAGE_NODE_DIR" "$NODE_DIR"
  STAGE_NODE_DIR=""
fi

# 2. Download and verify collar.mjs into $COLLAR_HOME/collar.mjs.
CLIENT_TMP="$TMP_DIR/collar.mjs"
curl -fsSL "${ORIGIN}/collar.mjs" -o "$CLIENT_TMP"
verify_sha256 "$CLIENT_TMP" "$EXPECTED_CLIENT_SHA256" "collar.mjs"
chmod 0755 "$CLIENT_TMP"
mv "$CLIENT_TMP" "$CLIENT_PATH"

# 3. Run collar.mjs install-host using the private Node runtime.
# Clear trap before exec isn't needed if we run normally so cleanup still runs.
"$NODE_BIN" "$CLIENT_PATH" install-host "$@"
