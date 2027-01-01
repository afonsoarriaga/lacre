#!/bin/bash
# Builds Lacre for the Mac App Store (D3): a Release build, the app group as in
# scripts/sign-release.sh, each bundle's App Store profile embedded, signed with the Apple
# Distribution certificate, then an installer package signed with the Mac Installer Distribution
# certificate, ready for Transporter. Both certificates must be in the login keychain. The
# profiles come from developer.apple.com (Profiles ▸ Mac App Store Connect) and stay outside the
# repository. Runs only Apple's tools.
# Usage: scripts/appstore.sh <team ID> <Lacre profile> <Lacre Mail profile>
set -euo pipefail
cd "$(dirname "$0")/.."

TEAM=$1
APP_PROFILE=$2
MAIL_PROFILE=$3
[[ $TEAM =~ ^[A-Z0-9]{10}$ ]] || { echo "Not a team ID: $TEAM" >&2; exit 1; }
BUNDLE=io.github.afonsoarriaga.Lacre
GROUP="$TEAM.$BUNDLE"

# The certificates, by hash, so another one with a similar name can't be picked.
identity() { security find-identity -v "$@" | awk -v team="($TEAM)" -v kind="$KIND" \
  'index($0, kind) && index($0, team) { print $2; exit }'; }
KIND="Apple Distribution:" SIGN=$(identity -p codesigning)
KIND="Installer" INSTALLER=$(identity)
[[ -n $SIGN ]] || { echo "No Apple Distribution certificate for $TEAM in the keychain" >&2; exit 1; }
[[ -n $INSTALLER ]] || { echo "No Mac Installer Distribution certificate for $TEAM" >&2; exit 1; }

# Each profile must be the App Store one for its bundle.
check_profile() {
  local plist
  plist=$(security cms -D -i "$1")
  [[ $(/usr/libexec/PlistBuddy -c "Print :Entitlements:com.apple.application-identifier" /dev/stdin <<<"$plist") == "$TEAM.$2" ]] \
    || { echo "$1 isn't a profile for $2" >&2; exit 1; }
  if /usr/libexec/PlistBuddy -c "Print :ProvisionedDevices" /dev/stdin <<<"$plist" >/dev/null 2>&1; then
    echo "$1 is a development profile, not an App Store one" >&2; exit 1
  fi
}
check_profile "$APP_PROFILE" "$BUNDLE"
check_profile "$MAIL_PROFILE" "$BUNDLE.Mail"

scripts/make-acknowledgements.sh
scripts/build.sh release

OUT=build/appstore
rm -rf "$OUT"
mkdir -p "$OUT"
APP="$OUT/Lacre.app"
ditto build/DerivedData/Build/Products/Release/Lacre.app "$APP"
MAIL="$APP/Contents/PlugIns/LacreMail.appex"
VERSION=$(/usr/libexec/PlistBuddy -c "Print CFBundleShortVersionString" "$APP/Contents/Info.plist")
BUILD=$(/usr/libexec/PlistBuddy -c "Print CFBundleVersion" "$APP/Contents/Info.plist")

for plist in "$APP/Contents/Info.plist" "$MAIL/Contents/Info.plist"; do
  /usr/libexec/PlistBuddy -c "Set :LacreAppGroup $GROUP" "$plist"
done
# The App Store updates this copy: no check for a newer version at lacre.cc (D28).
/usr/libexec/PlistBuddy -c "Set :LacreChecksForUpdates false" "$APP/Contents/Info.plist"
cp -X "$APP_PROFILE" "$APP/Contents/embedded.provisionprofile"
cp -X "$MAIL_PROFILE" "$MAIL/Contents/embedded.provisionprofile"
# No extended attributes (a downloaded profile's quarantine flag): the App Store refuses them.
xattr -cr "$APP"

# The entitlements: as for a team build, plus the identifiers the App Store checks against
# the profiles (Xcode adds these itself when it signs).
ENTITLEMENTS=$(mktemp -d)
trap 'rm -rf "$ENTITLEMENTS"' EXIT
for pair in "Lacre:$BUNDLE" "LacreMail:$BUNDLE.Mail"; do
  target=${pair%%:*} id=${pair#*:}
  file="$ENTITLEMENTS/$target.entitlements"
  sed "s/\\\$(TeamIdentifierPrefix)/$TEAM./" "apple/$target-Shared.entitlements" > "$file"
  /usr/libexec/PlistBuddy -c "Add :com.apple.application-identifier string $TEAM.$id" \
    -c "Add :com.apple.developer.team-identifier string $TEAM" "$file"
  grep -q "<string>$GROUP</string>" "$file" || { echo "No app group in $target's entitlements" >&2; exit 1; }
done

# Inside out: the extension, then the app.
codesign --force --options runtime --timestamp --sign "$SIGN" \
  --entitlements "$ENTITLEMENTS/LacreMail.entitlements" "$MAIL"
codesign --force --options runtime --timestamp --sign "$SIGN" \
  --entitlements "$ENTITLEMENTS/Lacre.entitlements" "$APP"
codesign --verify --deep --strict "$APP"
! xattr -lr "$APP" | grep -q com.apple.quarantine || { echo "Quarantine flag left in $APP" >&2; exit 1; }
for bundle in "$APP" "$MAIL"; do
  test -f "$bundle/Contents/Resources/PrivacyInfo.xcprivacy" \
    || { echo "No privacy manifest in $bundle" >&2; exit 1; }
done

PKG="$OUT/Lacre-${VERSION// /-}-$BUILD.pkg"
productbuild --component "$APP" /Applications --sign "$INSTALLER" "$PKG"
pkgutil --check-signature "$PKG" | head -3
echo "==> $PKG: upload it with Transporter (Mac App Store), signed in as the account holder"
