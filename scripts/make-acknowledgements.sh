#!/bin/sh
# Regenerates apple/Lacre/Credits.html (the About window's licence notices) from the crates
# compiled into the app: lacre-ffi's normal dependencies on both Mac architectures, without
# compile-time-only macro crates. Run after changing Rust dependencies; package.sh runs it too.
set -eu
cd "$(dirname "$0")/.."
LINKED=$(mktemp)
trap 'rm -f "$LINKED"' EXIT
for t in aarch64-apple-darwin x86_64-apple-darwin; do
  cargo tree --locked -p lacre-ffi -e normal,no-proc-macro --target "$t" --prefix none
done | sed 's/ (.*//; s/ v/ /' | sort -u > "$LINKED"
cargo metadata --format-version 1 --locked \
  | python3 -I scripts/make_acknowledgements.py apple/Lacre/Credits.html "$LINKED"
