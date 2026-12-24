#!/usr/bin/env bash
# From any checkout, using Rust 1.92.0, clang/llvm-ar 18 and Node 24.
set -euo pipefail
cd "$(dirname "$0")/../.."
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/offline/validation/target}"
export CC_wasm32_unknown_unknown="${CC_wasm32_unknown_unknown:-clang-18}"
export AR_wasm32_unknown_unknown="${AR_wasm32_unknown_unknown:-llvm-ar-18}"
export STUDIO_SOURCE="$PWD" RUSTC_WRAPPER="$PWD/offline/validation/compiler.sh"
[[ $(rustc --version) == rustc\ 1.92.0\ * ]]
# A standalone parent path dependency makes Cargo hash its absolute path.
# Stage both source trees together in one disposable workspace.
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir "$tmp/validation"
cp -r offline/{Cargo.toml,src} "$tmp/"
cp -r offline/validation/{Cargo.toml,src} "$tmp/validation/"
cp offline/validation/Cargo.lock "$tmp/"
printf '\n[workspace]\nmembers=["validation"]\nresolver="2"\n' >> "$tmp/Cargo.toml"
export STUDIO_SOURCE="$tmp"
manifest="$tmp/validation/Cargo.toml"

cargo build --frozen --manifest-path "$manifest" --release --bin studio-validation
cargo build --frozen --manifest-path "$manifest" --release --lib --target wasm32-unknown-unknown
node scripts/rc88-native-build.mjs "$@"
