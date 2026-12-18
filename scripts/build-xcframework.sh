#!/bin/bash
# Builds the Rust core for macOS (arm64 + x86_64) and packages it for Swift:
#   apple/LacreKit/Frameworks/LacreCoreFFI.xcframework   (universal static library + C header)
#   apple/LacreKit/Sources/LacreCore/Generated/LacreCore.swift   (UniFFI bindings)
# Both outputs are generated (git-ignored). Requires only rustup and Xcode.
#
# Usage: scripts/build-xcframework.sh [release|debug]   (default: release)
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
export PATH="$HOME/.cargo/bin:$PATH"
# Match the app's deployment target so the linker doesn't warn about newer object files.
export MACOSX_DEPLOYMENT_TARGET=26.0

PROFILE=${1:-release}
case "$PROFILE" in
  release) CARGO_FLAGS=(--release) ;;
  debug) CARGO_FLAGS=() ;;
  *) echo "usage: $0 [release|debug]" >&2; exit 2 ;;
esac
TARGETS=(aarch64-apple-darwin x86_64-apple-darwin)

echo "==> Building lacre-ffi ($PROFILE) for ${TARGETS[*]}"
for t in "${TARGETS[@]}"; do
  cargo build --quiet --locked -p lacre-ffi --target "$t" ${CARGO_FLAGS[@]+"${CARGO_FLAGS[@]}"}
done

OUT=build/ffi
rm -rf "$OUT"
mkdir -p "$OUT/lib" "$OUT/gen" "$OUT/Headers"

echo "==> Creating universal static library"
lipo -create \
  "target/aarch64-apple-darwin/$PROFILE/liblacre_ffi.a" \
  "target/x86_64-apple-darwin/$PROFILE/liblacre_ffi.a" \
  -output "$OUT/lib/liblacre_ffi.a"

echo "==> Generating Swift bindings"
cargo build --quiet --locked -p uniffi-bindgen-swift
target/debug/uniffi-bindgen-swift \
  "target/aarch64-apple-darwin/$PROFILE/liblacre_ffi.dylib" "$OUT/gen" \
  --swift-sources --headers --modulemap \
  --module-name LacreCoreFFI --modulemap-filename module.modulemap \
  --link-frameworks PCSC
cp "$OUT/gen/LacreCoreFFI.h" "$OUT/gen/module.modulemap" "$OUT/Headers/"

PKG=apple/LacreKit
XC=$PKG/Frameworks/LacreCoreFFI.xcframework
echo "==> Creating $XC"
rm -rf "$XC"
mkdir -p "$PKG/Frameworks"
xcodebuild -quiet -create-xcframework \
  -library "$OUT/lib/liblacre_ffi.a" -headers "$OUT/Headers" \
  -output "$XC"

mkdir -p "$PKG/Sources/LacreCore/Generated"
cp "$OUT/gen/LacreCore.swift" "$PKG/Sources/LacreCore/Generated/LacreCore.swift"

echo "==> Done: $XC"
