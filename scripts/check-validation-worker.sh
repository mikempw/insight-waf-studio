#!/usr/bin/env bash
# Recreate the original workspace layout without editing either checked-in lockfile.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/validation"
cp -R offline/src offline/Cargo.toml "$work/"
cp -R offline/validation/src offline/validation/Cargo.toml "$work/validation/"
cp offline/validation/Cargo.lock "$work/Cargo.lock"
printf '\n[workspace]\nmembers = ["validation"]\n' >> "$work/Cargo.toml"
export CARGO_TARGET_DIR="$work/target"
cargo build --locked --offline --release --lib --target wasm32-unknown-unknown \
  --manifest-path "$work/Cargo.toml" -p studio-validation
node scripts/rc88-native-build.mjs
