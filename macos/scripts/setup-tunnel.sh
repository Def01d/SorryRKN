#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MACOS_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
RUNTIME_DIR="$MACOS_ROOT/runtime/tunnel"
CACHE_DIR="$MACOS_ROOT/dist/tunnel-cache"

VERSION="v1.14.4"
ARCH="${ARCH:-$(uname -m)}"
case "$ARCH" in
    arm64|aarch64)
        SB_ARCH="darwin-arm64"
        ARCHIVE_NAME="sing-box-1.14.4-darwin-arm64.tar.gz"
        EXPECTED_SHA256="0d8c7f5ed5d587b0f1a5e9772a708ec3bfa4ac4c9329604b01d8d9c2ba406838"
        ;;
    x86_64|amd64)
        SB_ARCH="darwin-amd64"
        ARCHIVE_NAME="sing-box-1.14.4-darwin-amd64.tar.gz"
        EXPECTED_SHA256="eae86b9b033bba50b7c44ab719e4bfac0aca05efd28483390ed3aa510f32db25"
        ;;
    *)
        echo "Unsupported macOS arch: $ARCH" >&2
        exit 1
        ;;
esac

mkdir -p "$RUNTIME_DIR" "$CACHE_DIR"

ARCHIVE_PATH="$CACHE_DIR/$ARCHIVE_NAME"
URL="https://github.com/SagerNet/sing-box/releases/download/$VERSION/$ARCHIVE_NAME"

verify_sha256() {
    local file="$1"
    local expected="$2"
    local actual
    actual="$(shasum -a 256 "$file" | awk '{print $1}')"
    [[ "$actual" == "$expected" ]]
}

if [[ ! -f "$ARCHIVE_PATH" ]] || ! verify_sha256 "$ARCHIVE_PATH" "$EXPECTED_SHA256"; then
    echo "Downloading $ARCHIVE_NAME..."
    curl -fL --retry 2 --retry-delay 2 "$URL" -o "$ARCHIVE_PATH"
fi

if ! verify_sha256 "$ARCHIVE_PATH" "$EXPECTED_SHA256"; then
    echo "SHA-256 verification failed for $ARCHIVE_PATH" >&2
    exit 1
fi

EXTRACT_DIR="$CACHE_DIR/extract-$SB_ARCH"
rm -rf "$EXTRACT_DIR"
mkdir -p "$EXTRACT_DIR"
tar -xzf "$ARCHIVE_PATH" -C "$EXTRACT_DIR"

UPSTREAM_DIR="$EXTRACT_DIR/sing-box-1.14.4-$SB_ARCH"
cp -f "$UPSTREAM_DIR/sing-box" "$RUNTIME_DIR/sing-box"
chmod 755 "$RUNTIME_DIR/sing-box"
if [[ -f "$UPSTREAM_DIR/LICENSE" ]]; then
    cp -f "$UPSTREAM_DIR/LICENSE" "$RUNTIME_DIR/LICENSE"
fi

echo "Verified and installed sing-box ($SB_ARCH) at $RUNTIME_DIR/sing-box"
