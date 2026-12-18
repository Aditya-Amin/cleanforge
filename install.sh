#!/bin/sh
# CleanForge installer.
#
# Downloads the prebuilt Linux x86_64 release binary, verifies its SHA-256
# checksum against the published checksums.txt, and installs it to a bin
# directory (default: ~/.local/bin).
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/Aditya-Amin/cleanforge/main/install.sh | sh
#
# Environment:
#   CLEANFORGE_VERSION   Release tag to install (default: latest).
#                        Example: CLEANFORGE_VERSION=v0.1.0
#   CLEANFORGE_BIN_DIR   Install directory (default: $HOME/.local/bin).
#   CLEANFORGE_BASE_URL  Download base URL override; defaults to the GitHub
#                        releases page for Aditya-Amin/cleanforge. Point it at
#                        a mirror to install without github.com.
set -eu

REPO="Aditya-Amin/cleanforge"
ASSET="cleanforge-linux-x86_64"
CHECKSUMS_ASSET="checksums.txt"

VERSION="${CLEANFORGE_VERSION:-latest}"
BIN_DIR="${CLEANFORGE_BIN_DIR:-$HOME/.local/bin}"
BASE_URL="${CLEANFORGE_BASE_URL:-https://github.com/$REPO/releases}"

if [ "$VERSION" = "latest" ]; then
  DOWNLOAD_BASE="$BASE_URL/latest/download"
else
  DOWNLOAD_BASE="$BASE_URL/download/$VERSION"
fi

die() {
  echo "install.sh: error: $*" >&2
  exit 1
}

# --- platform check ---------------------------------------------------------

os="$(uname -s)"
arch="$(uname -m)"
[ "$os" = "Linux" ] || die "unsupported operating system: $os (prebuilt binaries are Linux-only)"
case "$arch" in
  x86_64 | amd64) ;;
  *)
    die "unsupported architecture: $arch (no prebuilt binary; build from source with: cargo build --release)"
    ;;
esac

# --- prerequisites ----------------------------------------------------------

if command -v curl >/dev/null 2>&1; then
  fetch() { curl -fsSL -o "$2" "$1"; }
elif command -v wget >/dev/null 2>&1; then
  fetch() { wget -q -O "$2" "$1"; }
else
  die "curl or wget is required"
fi

if command -v sha256sum >/dev/null 2>&1; then
  sha256_of() { sha256sum "$1" | cut -d ' ' -f 1; }
elif command -v shasum >/dev/null 2>&1; then
  sha256_of() { shasum -a 256 "$1" | cut -d ' ' -f 1; }
else
  die "sha256sum or shasum is required to verify the download"
fi

# --- download + verify ------------------------------------------------------

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT INT TERM

echo "Downloading CleanForge ($VERSION) for linux-x86_64..."
fetch "$DOWNLOAD_BASE/$ASSET" "$tmp/$ASSET" \
  || die "download failed: $DOWNLOAD_BASE/$ASSET"
fetch "$DOWNLOAD_BASE/$CHECKSUMS_ASSET" "$tmp/$CHECKSUMS_ASSET" \
  || die "download failed: $DOWNLOAD_BASE/$CHECKSUMS_ASSET"

chmod +x "$tmp/$ASSET"

expected="$(grep -E " $ASSET\$" "$tmp/$CHECKSUMS_ASSET" | cut -d ' ' -f 1 | head -n 1)"
[ -n "$expected" ] || die "no entry for $ASSET in $CHECKSUMS_ASSET"

actual="$(sha256_of "$tmp/$ASSET")"
if [ "$actual" != "$expected" ]; then
  echo "install.sh: error: checksum mismatch for $ASSET" >&2
  echo "  expected: $expected" >&2
  echo "  actual:   $actual" >&2
  exit 1
fi
echo "Checksum verified: $actual"

# --- install ----------------------------------------------------------------

mkdir -p "$BIN_DIR" || die "cannot create $BIN_DIR"
install -m 755 "$tmp/$ASSET" "$BIN_DIR/cleanforge" 2>/dev/null \
  || { cp "$tmp/$ASSET" "$BIN_DIR/cleanforge" && chmod 755 "$BIN_DIR/cleanforge"; } \
  || die "cannot write $BIN_DIR/cleanforge"

echo "Installed: $BIN_DIR/cleanforge"

case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *)
    echo "Note: $BIN_DIR is not on your PATH. Add it with:" >&2
    echo "  export PATH=\"$BIN_DIR:\$PATH\"" >&2
    ;;
esac

if "$BIN_DIR/cleanforge" --version >/dev/null 2>&1; then
  echo "Verified: $("$BIN_DIR/cleanforge" --version)"
else
  echo "Warning: the installed binary did not report a version." >&2
  echo "It may require glibc, OpenSSL 3, zlib, zstd and the GCC runtime." >&2
fi
