#!/bin/sh
set -eu

REPO="Aditya-Amin/cleanforge"
ASSET="cleanforge-linux-x86_64"
VERSION="${CLEANFORGE_VERSION:-latest}"

fail() {
    printf 'CleanForge installer: %s\n' "$*" >&2
    exit 1
}

command -v curl >/dev/null 2>&1 || fail "curl is required"
command -v sha256sum >/dev/null 2>&1 || fail "sha256sum is required"
command -v install >/dev/null 2>&1 || fail "'install' command is required"
command -v awk >/dev/null 2>&1 || fail "awk is required"

[ "$(uname -s)" = "Linux" ] || fail "this installer currently supports Linux only"
ARCH="$(uname -m)"
case "$ARCH" in
    x86_64|amd64) ;;
    *) fail "unsupported architecture: $ARCH (currently supported: x86_64)" ;;
esac

[ -n "${HOME:-}" ] || fail "HOME is not set"
INSTALL_DIR="${CLEANFORGE_INSTALL_DIR:-$HOME/.local/bin}"
case "$INSTALL_DIR" in
    /*) ;;
    *) fail "CLEANFORGE_INSTALL_DIR must be an absolute path" ;;
esac

if [ "$VERSION" = "latest" ]; then
    DOWNLOAD_BASE="https://github.com/$REPO/releases/latest/download"
else
    case "$VERSION" in
        v*) TAG="$VERSION" ;;
        *) TAG="v$VERSION" ;;
    esac
    DOWNLOAD_BASE="https://github.com/$REPO/releases/download/$TAG"
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/cleanforge-install.XXXXXX")"
cleanup() {
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT HUP INT TERM

printf 'Downloading CleanForge (%s, Linux x86_64)...\n' "$VERSION"
curl --fail --location --silent --show-error --retry 3 \
    --connect-timeout 10 --max-time 300 \
    "$DOWNLOAD_BASE/$ASSET" --output "$TMP_DIR/$ASSET"
curl --fail --location --silent --show-error --retry 3 \
    --connect-timeout 10 --max-time 60 \
    "$DOWNLOAD_BASE/checksums.txt" --output "$TMP_DIR/checksums.txt"

EXPECTED="$(awk -v asset="$ASSET" '$2 == asset { print $1 }' "$TMP_DIR/checksums.txt")"
case "$EXPECTED" in
    ""|*[!0123456789abcdefABCDEF]*) fail "missing or invalid SHA-256 entry for $ASSET" ;;
esac
[ "${#EXPECTED}" -eq 64 ] || fail "invalid SHA-256 length for $ASSET"

printf '%s  %s\n' "$EXPECTED" "$TMP_DIR/$ASSET" | sha256sum --check --status - \
    || fail "SHA-256 verification failed; refusing to install"

mkdir -p "$INSTALL_DIR"
[ -d "$INSTALL_DIR" ] || fail "install destination is not a directory: $INSTALL_DIR"
STAGED="$INSTALL_DIR/.cleanforge.$$"
cleanup_staged() {
    rm -f "$STAGED"
}
trap 'cleanup_staged; cleanup' EXIT HUP INT TERM

install -m 0755 "$TMP_DIR/$ASSET" "$STAGED"
mv -f "$STAGED" "$INSTALL_DIR/cleanforge"

printf '\nCleanForge installed successfully:\n  %s/cleanforge\n' "$INSTALL_DIR"
"$INSTALL_DIR/cleanforge" --version

case ":$PATH:" in
    *":$INSTALL_DIR:"*) ;;
    *)
        printf '\n%s is not currently on PATH. Add this line to your shell profile:\n' "$INSTALL_DIR"
        printf '  export PATH="%s:$PATH"\n' "$INSTALL_DIR"
        ;;
esac

printf '\nRun: cleanforge\n'
