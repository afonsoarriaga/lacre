#!/bin/sh
# Lists the licence of every crate linked into non-dev builds and fails on anything that
# isn't on the permissive allow-list. MPL-2.0 is allowed for UniFFI only (approved 2026-11-08).
# Needs only cargo + the system python3; no extra tools.
set -eu
cd "$(dirname "$0")/.."
cargo metadata --format-version 1 --locked --filter-platform aarch64-apple-darwin | python3 -I scripts/check_licenses.py
