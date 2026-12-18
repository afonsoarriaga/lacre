#!/bin/bash
# Signs a release build of Lacre with a Developer ID, for notarising (D3). The build is made
# without a team (scripts/package.sh, on GitHub with no secrets); this gives it the team's app
# group, so its Mail extension shares data with the app (D27), and signs the extension, then the
# app, with the hardened runtime and a secure timestamp. Runs only Apple's tools.
# Usage: scripts/sign-release.sh <Lacre.app> "<signing identity>" <team ID>
set -euo pipefail
cd "$(dirname "$0")/.."

APP=$1
IDENTITY=$2
TEAM=$3
[[ $TEAM =~ ^[A-Z0-9]{10}$ ]] || { echo "Not a team ID: $TEAM" >&2; exit 1; }
GROUP="$TEAM.io.github.afonsoarriaga.Lacre"
MAIL="$APP/Contents/PlugIns/LacreMail.appex"

# The app group, as Xcode writes it for a team build ($(TeamIdentifierPrefix) is "TEAM.").
for plist in "$APP/Contents/Info.plist" "$MAIL/Contents/Info.plist"; do
  /usr/libexec/PlistBuddy -c "Set :LacreAppGroup $GROUP" "$plist"
done
ENTITLEMENTS=$(mktemp -d)
trap 'rm -rf "$ENTITLEMENTS"' EXIT
for target in Lacre LacreMail; do
  sed "s/\\\$(TeamIdentifierPrefix)/$TEAM./" "apple/$target-Shared.entitlements" > "$ENTITLEMENTS/$target.entitlements"
  grep -q "<string>$GROUP</string>" "$ENTITLEMENTS/$target.entitlements" \
    || { echo "No app group in $target's entitlements" >&2; exit 1; }
done

# Inside out: the extension, then the app.
codesign --force --options runtime --timestamp --sign "$IDENTITY" \
  --entitlements "$ENTITLEMENTS/LacreMail.entitlements" "$MAIL"
codesign --force --options runtime --timestamp --sign "$IDENTITY" \
  --entitlements "$ENTITLEMENTS/Lacre.entitlements" "$APP"
codesign --verify --deep --strict "$APP"
echo "==> Signed $APP for team $TEAM"
