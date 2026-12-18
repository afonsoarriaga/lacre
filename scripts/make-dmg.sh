#!/bin/bash
# The disk image: the app, an Applications shortcut and "Read Me First.txt" (D3).
# Usage: scripts/make-dmg.sh <Lacre.app> <out.dmg>
set -euo pipefail
cd "$(dirname "$0")/.."

APP=$1
DMG=$2
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
ditto "$APP" "$STAGE/Lacre.app"
ln -s /Applications "$STAGE/Applications"
cp "packaging/Read Me First.txt" "$STAGE/"
mkdir -p "$(dirname "$DMG")"
rm -f "$DMG"
hdiutil create -quiet -volname "Lacre" -srcfolder "$STAGE" -fs HFS+ -format UDZO "$DMG"
echo "==> $DMG ($(du -h "$DMG" | cut -f1))"
