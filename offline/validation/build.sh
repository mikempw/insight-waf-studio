#!/usr/bin/env bash
# From any checkout, using Rust 1.92.0, clang/llvm-ar 18 and Node 24.
set -euo pipefail
cd "$(dirname "$0")/../.."
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
output="${CARGO_TARGET_DIR:-$PWD/offline/validation/target}"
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
# Cargo can reuse dependencies built without the path-remapping wrapper.
# Isolate intermediate files even when the requested output already contains
# a strict verifier build. Publish only the two checked artifacts.
export STUDIO_SOURCE="$tmp" CARGO_TARGET_DIR="$tmp/target"
manifest="$tmp/validation/Cargo.toml"

cargo build --frozen --manifest-path "$manifest" --release --bin studio-validation
cargo build --frozen --manifest-path "$manifest" --release --lib --target wasm32-unknown-unknown
node scripts/rc88-native-build.mjs "$@"

publish_artifact() {
    local rel="$1" mode="$2" stage
    mkdir -p "$output/${rel%/*}"
    stage=$(mktemp "$output/$rel.XXXXXXXX")
    if ! install -m "$mode" "$CARGO_TARGET_DIR/$rel" "$stage" ||
       ! mv -fT -- "$stage" "$output/$rel"; then
        rm -f -- "$stage"
        return 1
    fi
}
publish_artifact wasm32-unknown-unknown/release/studio_validation.wasm 644
publish_artifact release/studio-validation 755
