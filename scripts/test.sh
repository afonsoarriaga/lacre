#!/bin/bash
# Every automated check. Software keys only: nothing here talks to a YubiKey.
# Needs the XCFramework (scripts/build-xcframework.sh) for the Swift tests.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
export PATH="$HOME/.cargo/bin:$PATH"

echo "==> cargo fmt --check"
cargo fmt --all --check
echo "==> cargo clippy"
cargo clippy --quiet --locked --workspace --all-targets -- -D warnings
echo "==> cargo test"
cargo test --quiet --locked --workspace
echo "==> licences"
scripts/check-licenses.sh
echo "==> swift test (LacreKit)"
swift test --quiet --package-path apple/LacreKit
echo "==> all checks passed"
