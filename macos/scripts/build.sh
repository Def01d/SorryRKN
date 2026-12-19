#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MACOS_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$MACOS_ROOT/.." && pwd)"
GO_SRC="$REPO_ROOT/windows/src"

ARCH="${ARCH:-$(uname -m)}"
case "$ARCH" in
    arm64|aarch64)
        GO_ARCH="arm64"
        SWIFT_TARGET="arm64-apple-macosx13.0"
        DMG_ARCH="arm64"
        ;;
    x86_64|amd64)
        GO_ARCH="amd64"
        SWIFT_TARGET="x86_64-apple-macosx13.0"
        DMG_ARCH="amd64"
        ;;
    *)
        echo "Unsupported arch: $ARCH" >&2
        exit 1
        ;;
esac

if [[ -z "${GO_BIN:-}" ]]; then
    if command -v go >/dev/null 2>&1; then
        GO_BIN="$(command -v go)"
    elif [[ -x "/Users/def01d/ORKA/.mac-tools/go/bin/go" ]]; then
        GO_BIN="/Users/def01d/ORKA/.mac-tools/go/bin/go"
    elif [[ -x "/opt/homebrew/bin/go" ]]; then
        GO_BIN="/opt/homebrew/bin/go"
    elif [[ -x "/usr/local/go/bin/go" ]]; then
        GO_BIN="/usr/local/go/bin/go"
    else
        echo "Go toolchain not found. Install Go or pass GO_BIN=/path/to/go" >&2
        exit 1
    fi
fi

SING_BOX_BIN="$MACOS_ROOT/runtime/tunnel/sing-box"
if [[ ! -x "$SING_BOX_BIN" ]]; then
    ARCH="$ARCH" "$SCRIPT_DIR/setup-tunnel.sh"
fi

DIST_DIR="$MACOS_ROOT/dist"
APP_BUNDLE="$DIST_DIR/SorryRKN.app"
CONTENTS_DIR="$APP_BUNDLE/Contents"
MACOS_DIR="$CONTENTS_DIR/MacOS"
RES_DIR="$CONTENTS_DIR/Resources"

rm -rf "$APP_BUNDLE"
mkdir -p "$MACOS_DIR" "$RES_DIR"

echo "Building sorryrkn-engine ($GO_ARCH)..."
GOOS=darwin GOARCH="$GO_ARCH" CGO_ENABLED=0 "$GO_BIN" -C "$GO_SRC" build \
    -trimpath -ldflags "-s -w" \
    -o "$RES_DIR/sorryrkn-engine" \
    ./cmd/sorryrkn-macos

echo "Copying verified sing-box..."
cp -f "$SING_BOX_BIN" "$RES_DIR/sing-box"
chmod 755 "$RES_DIR/sing-box" "$RES_DIR/sorryrkn-engine"

ICON_SRC="$GO_SRC/resources/icon.png"
if [[ -f "$ICON_SRC" ]] && command -v sips >/dev/null 2>&1 && command -v iconutil >/dev/null 2>&1; then
    ICONSET="$DIST_DIR/AppIcon.iconset"
    rm -rf "$ICONSET"
    mkdir -p "$ICONSET"
    for sz in 16 32 128 256 512; do
        sips -z "$sz" "$sz" "$ICON_SRC" --out "$ICONSET/icon_${sz}x${sz}.png" >/dev/null
        sz2=$((sz * 2))
        sips -z "$sz2" "$sz2" "$ICON_SRC" --out "$ICONSET/icon_${sz}x${sz}@2x.png" >/dev/null
    done
    iconutil -c icns "$ICONSET" -o "$RES_DIR/AppIcon.icns"
    rm -rf "$ICONSET"
fi

if [[ -z "${SDKROOT:-}" ]] && [[ -d "/Library/Developer/CommandLineTools/SDKs/MacOSX26.5.sdk" ]] && [[ ! -f "/Library/Developer/CommandLineTools/usr/lib/swift/host/plugins/libSwiftUIMacros.dylib" ]]; then
    export SDKROOT="/Library/Developer/CommandLineTools/SDKs/MacOSX26.5.sdk"
fi

echo "Compiling SwiftUI macOS app ($SWIFT_TARGET)..."
swiftc -swift-version 5 -O -parse-as-library \
    -target "$SWIFT_TARGET" \
    -framework Cocoa \
    -framework SwiftUI \
    -o "$MACOS_DIR/SorryRKN" \
    "$MACOS_ROOT/src/"*.swift

cat > "$CONTENTS_DIR/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>ru</string>
    <key>CFBundleExecutable</key>
    <string>SorryRKN</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>io.github.def01d.sorryrkn.macos</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>SorryRKN</string>
    <key>CFBundleDisplayName</key>
    <string>SorryRKN</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>1.1.0</string>
    <key>CFBundleVersion</key>
    <string>10100</string>
    <key>LSMinimumSystemVersion</key>
    <string>13.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
PLIST

echo "Ad-hoc signing SorryRKN.app..."
codesign --force --deep --sign - "$APP_BUNDLE"

DMG_STAGE="$DIST_DIR/dmg-stage"
DMG_PATH="$DIST_DIR/SorryRKN-macOS-$DMG_ARCH.dmg"
rm -rf "$DMG_STAGE" "$DMG_PATH"
mkdir -p "$DMG_STAGE"
cp -R "$APP_BUNDLE" "$DMG_STAGE/"
ln -s /Applications "$DMG_STAGE/Applications"

echo "Creating $DMG_PATH..."
hdiutil create -volname "SorryRKN" -srcfolder "$DMG_STAGE" -ov -format UDZO "$DMG_PATH" >/dev/null
rm -rf "$DMG_STAGE"

echo "Built:"
echo "  App: $APP_BUNDLE"
echo "  DMG: $DMG_PATH"
shasum -a 256 "$DMG_PATH"
