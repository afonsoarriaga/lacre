#!/bin/sh
# The website's screenshots (website/images/{read,compose,contacts,key}-{light,dark}.png; My Key
# in full, as tall as its page): a debug
# build photographs its own window with made-up people and keys, then the main pane is cropped
# out (the sidebar's glass doesn't show in a snapshot). Reads none of your data.
# Leave the Mac alone while it runs: if another app takes the focus, the window looks inactive
# (grey title, no accent colour). Check the pictures, and run it again if so.
set -eu
cd "$(dirname "$0")/.."
scripts/build.sh debug
# A copy signed here without the sandbox, so its pictures land in your temporary folder: macOS
# keeps other apps out of Lacre's own container.
APP=build/snapshots/Lacre.app
rm -rf build/snapshots && mkdir -p build/snapshots
ditto build/DerivedData/Build/Products/Debug/Lacre.app "$APP"
PLIST=$(mktemp)
printf '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict/></plist>\n' > "$PLIST"
codesign --force --sign - --entitlements "$PLIST" "$APP" 2>/dev/null
rm -f "$PLIST"
SHOTS="${TMPDIR%/}/snapshots-site"
rm -rf "$SHOTS"
open -n -W --env LACRE_SNAPSHOTS_SITE=1 "$APP"
for f in "$SHOTS"/*.png; do
  h=$(sips -g pixelHeight "$f" | awk '/pixelHeight/ {print $2}')
  sips -c "$h" 1600 --cropOffset 0 400 "$f" --out "website/images/$(basename "$f")" >/dev/null
done
for f in website/images/key-*.png; do swift scripts/trim-bottom.swift "$f" 48; done
ls -l website/images
