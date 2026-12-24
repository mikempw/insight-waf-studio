#!/usr/bin/env bash
# Build a test fixture for reproducing historical RC.88 receipts only.
# Never install the historical executable on the active verification path.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
test "$(uname -sm)" = 'Linux x86_64'
revision=e79369cfe45fcba86c0487c47753a557ae599bdf
expected=873d0801429a2b4c67d701a2c04ffe11d37905d93b11af099f69d6b9842cf4d7
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
git archive "$revision" offline/Cargo.lock offline/Cargo.toml offline/src | tar -xf - -C "$work"
unset CARGO_TARGET_DIR RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
(
 cd "$work"
 cargo build --locked --offline --release --manifest-path offline/Cargo.toml --bin bigip-offline
 printf '%s  %s\n' "$expected" offline/target/release/bigip-offline | sha256sum --check
)
install -Dm755 "$work/offline/target/release/bigip-offline" offline/bin/rc88/bigip-offline
