#!/usr/bin/env bash
# Linux/WSL. Test only committed source in fresh directories. Requires
# preloaded Rust targets, crates and npm cache. No device configuration.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
revision=$(git rev-parse --verify HEAD^{commit})
test "$(uname -sm)" = 'Linux x86_64'
case $(node -p 'process.versions.node') in 24.*) ;; *) echo 'Node 24 required' >&2; exit 1;; esac
echo "Checking $revision"
node -v
cargo --version
rustc --version
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
unset CARGO_TARGET_DIR RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
export CARGO_NET_OFFLINE=true
for pass in first second; do
  dst="$work/$pass"
  mkdir "$dst"
  git archive "$revision" | tar -xf - -C "$dst"
  (
    cd "$dst"
    npm ci --offline --ignore-scripts --no-fund --no-audit
    npm ls --omit=dev
    cargo build --locked --offline --release --manifest-path offline/Cargo.toml --bin bigip-offline
    cargo build --locked --offline --release --manifest-path offline/Cargo.toml --lib --target wasm32-unknown-unknown
    cargo build --locked --offline --release --manifest-path replay/Cargo.toml
    cp public/offline-worker.js "$work/$pass-worker"
    python3 scripts/worker.py
    cmp "$work/$pass-worker" public/offline-worker.js
    sha256sum offline/target/release/bigip-offline offline/target/wasm32-unknown-unknown/release/bigip_offline.wasm \
      replay/target/release/insight-replay public/offline-worker.js > "$work/$pass-sums"
  )
done
diff -u "$work/first-sums" "$work/second-sums"
cat "$work/first-sums"
# Build the separate historical CLI from the pinned pre-fix revision.
GIT_DIR="$(git rev-parse --absolute-git-dir)" bash "$work/first/scripts/build-recorded-cli.sh"
cd "$work/first"
install -Dm755 offline/target/release/bigip-offline offline/bin/linux-x86_64/bigip-offline
cargo build --locked --offline --release --manifest-path offline/Cargo.toml --example asm_lab_recovery
cargo test --locked --offline --manifest-path offline/Cargo.toml
cargo test --locked --offline --manifest-path replay/Cargo.toml
node --test test/*.test.mjs
node --test test/*integration.mjs
echo "Clean-source candidate checks passed for $revision. No deployment authority."
