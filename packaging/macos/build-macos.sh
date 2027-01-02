#!/bin/bash
# Build Hogg Legal for macOS (Apple Silicon + Intel universal), package as
# "Hogg Legal.app" and a .dmg. Run on a Mac with Rust installed.
# Signing/notarisation run only when the environment variables are set:
#   APPLE_SIGNING_IDENTITY="Developer ID Application: ... (TEAMID)"
#   APPLE_ID, APPLE_TEAM_ID, APPLE_APP_PASSWORD  (for notarytool)
set -euo pipefail
cd "$(dirname "$0")/../.."

rustup target add aarch64-apple-darwin x86_64-apple-darwin
cargo build --release --target aarch64-apple-darwin
cargo build --release --target x86_64-apple-darwin

APP="dist/Hogg Legal.app"
rm -rf "$APP" dist/HoggLegal-1.0.2-macos.dmg
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
lipo -create \
  target/aarch64-apple-darwin/release/hogg-legal \
  target/x86_64-apple-darwin/release/hogg-legal \
  -output "$APP/Contents/MacOS/hogg-legal"
cp packaging/macos/Info.plist "$APP/Contents/Info.plist"
cp LICENSE README.md "$APP/Contents/Resources/"
# Launcher: double-clicking the app starts the server and opens the GUI.
cat > "$APP/Contents/MacOS/hogg-legal-launcher" <<'EOF'
#!/bin/bash
DIR="$(cd "$(dirname "$0")" && pwd)"
exec "$DIR/hogg-legal" serve --open
EOF
chmod +x "$APP/Contents/MacOS/hogg-legal" "$APP/Contents/MacOS/hogg-legal-launcher"

if [ -n "${APPLE_SIGNING_IDENTITY:-}" ]; then
  codesign --force --options runtime --timestamp \
    --sign "$APPLE_SIGNING_IDENTITY" "$APP"
  codesign --verify --deep --strict "$APP"
  echo "Signed with $APPLE_SIGNING_IDENTITY"
else
  echo "WARNING: unsigned build. Set APPLE_SIGNING_IDENTITY to sign."
fi

hdiutil create -volname "Hogg Legal" -srcfolder "$APP" -ov -format UDZO \
  dist/HoggLegal-1.0.2-macos.dmg

if [ -n "${APPLE_ID:-}" ] && [ -n "${APPLE_TEAM_ID:-}" ] && [ -n "${APPLE_APP_PASSWORD:-}" ]; then
  xcrun notarytool submit dist/HoggLegal-1.0.2-macos.dmg \
    --apple-id "$APPLE_ID" --team-id "$APPLE_TEAM_ID" \
    --password "$APPLE_APP_PASSWORD" --wait
  xcrun stapler staple dist/HoggLegal-1.0.2-macos.dmg
  echo "Notarised and stapled."
else
  echo "WARNING: not notarised. Set APPLE_ID/APPLE_TEAM_ID/APPLE_APP_PASSWORD."
fi
echo "Built dist/HoggLegal-1.0.2-macos.dmg"
