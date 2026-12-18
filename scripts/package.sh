#!/bin/bash
# Builds a Release Lacre.app and wraps it in a disk image:
# build/dist/Lacre-<version>.dmg with the app, an Applications shortcut and "Read Me First.txt".
# Ad-hoc signed and not notarised: on GitHub, scripts/sign-release.sh then signs it with the
# Developer ID and the release workflow notarises it (D3). An ad-hoc copy opens once via
# System Settings > Privacy & Security > Open Anyway, and its Mail extension can't decrypt.
set -euo pipefail
cd "$(dirname "$0")/.."

scripts/make-acknowledgements.sh
scripts/build.sh release

APP=build/DerivedData/Build/Products/Release/Lacre.app
VERSION=$(/usr/libexec/PlistBuddy -c "Print CFBundleShortVersionString" "$APP/Contents/Info.plist")

echo "==> Checking the app"
codesign --verify --deep --strict "$APP"
lipo -archs "$APP/Contents/MacOS/Lacre" | grep -q "x86_64 arm64\|arm64 x86_64" \
  || { echo "Lacre isn't universal: $(lipo -archs "$APP/Contents/MacOS/Lacre")"; exit 1; }
test -f "$APP/Contents/Resources/Credits.html" || { echo "Credits.html (licences) missing"; exit 1; }

echo "==> Making the disk image"
scripts/make-dmg.sh "$APP" "build/dist/Lacre-${VERSION// /-}.dmg"  # "2.0" → Lacre-2.0.dmg; "2.1 beta" → Lacre-2.1-beta.dmg
