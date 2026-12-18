#!/bin/bash
# One command to build the app: Rust core → XCFramework → Lacre.app (unsigned, ad-hoc).
# Output: build/DerivedData/Build/Products/<Config>/Lacre.app
#
# Usage: scripts/build.sh [debug|release]   (default: debug)
#
# LACRE_TEAM=<team ID> signs with that team's Apple Development certificate instead, with the app
# group the Mail extension shares with the app (Lacre-Shared.entitlements, D27). Ad-hoc builds
# work without it, except for what needs the app group.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

case "${1:-debug}" in
  debug) CONFIG=Debug ;;
  release) CONFIG=Release ;;
  *) echo "usage: $0 [debug|release]" >&2; exit 2 ;;
esac

scripts/build-xcframework.sh release

echo "==> Building Lacre.app ($CONFIG)"
# Xcode logs a harmless "IDEMacPlaceholder ... missing operatingSystemVersion" line for the
# generic macOS destination; hide it.
SIGNING=()
if [ -n "${LACRE_TEAM:-}" ]; then
  SIGNING=(DEVELOPMENT_TEAM="$LACRE_TEAM" CODE_SIGN_IDENTITY="Apple Development" CODE_SIGN_STYLE=Manual
    LACRE_ENTITLEMENTS=-Shared)
fi
xcodebuild -quiet -project apple/Lacre.xcodeproj -scheme Lacre -configuration "$CONFIG" \
  -destination "generic/platform=macOS" -derivedDataPath build/DerivedData ${SIGNING[@]+"${SIGNING[@]}"} build 2>&1 \
  | { grep -v "IDEMacPlaceholder" || true; }
echo "==> build/DerivedData/Build/Products/$CONFIG/Lacre.app"
