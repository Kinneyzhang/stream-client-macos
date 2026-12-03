#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
MODE="${1:-release}"
APP_NAME="StreamClient"
APP_BUNDLE="${ROOT_DIR}/build/${APP_NAME}.app"

if [[ "$MODE" == "release" ]]; then
    echo "==> Building Rust core (release)..."
    MACOSX_DEPLOYMENT_TARGET=15.0 cargo build --manifest-path "${ROOT_DIR}/rust/Cargo.toml" --release
    touch "${ROOT_DIR}/swift/Sources/CStreamClientCore/shim.c"
    echo "==> Building Swift app (release)..."
    (cd "${ROOT_DIR}/swift" && swift build -c release)
    BIN_PATH="${ROOT_DIR}/swift/.build/release/StreamClientApp"
else
    echo "==> Building Rust core (debug)..."
    MACOSX_DEPLOYMENT_TARGET=15.0 cargo build --manifest-path "${ROOT_DIR}/rust/Cargo.toml"
    touch "${ROOT_DIR}/swift/Sources/CStreamClientCore/shim.c"
    echo "==> Building Swift app (debug)..."
    (cd "${ROOT_DIR}/swift" && swift build)
    BIN_PATH="${ROOT_DIR}/swift/.build/debug/StreamClientApp"
fi

echo "==> Assembling ${APP_BUNDLE}..."
rm -rf "${APP_BUNDLE}"
mkdir -p "${APP_BUNDLE}/Contents/MacOS" "${APP_BUNDLE}/Contents/Resources"
cp "${BIN_PATH}" "${APP_BUNDLE}/Contents/MacOS/${APP_NAME}"
chmod +x "${APP_BUNDLE}/Contents/MacOS/${APP_NAME}"

cat > "${APP_BUNDLE}/Contents/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>StreamClient</string>
    <key>CFBundleIdentifier</key>
    <string>dev.stream.macos-client</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>StreamClient</string>
    <key>CFBundleDisplayName</key>
    <string>StreamClient</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>0.1.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSMinimumSystemVersion</key>
    <string>15.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSSupportsAutomaticGraphicsSwitching</key>
    <false/>
    <key>NSMicrophoneUsageDescription</key>
    <string>StreamClient captures microphone audio to send to your paired stream-host session.</string>
    <key>CFBundleURLTypes</key>
    <array>
        <dict>
            <key>CFBundleTypeRole</key>
            <string>Viewer</string>
            <key>CFBundleURLName</key>
            <string>dev.stream.pair</string>
            <key>CFBundleURLSchemes</key>
            <array>
                <string>sunshine</string>
            </array>
        </dict>
    </array>
</dict>
</plist>
EOF

echo "==> Ad-hoc signing ${APP_BUNDLE}..."
codesign --force --deep --sign - "${APP_BUNDLE}"

echo "==> Verifying linked libraries..."
otool -L "${APP_BUNDLE}/Contents/MacOS/${APP_NAME}"
echo "==> Done: ${APP_BUNDLE}"
