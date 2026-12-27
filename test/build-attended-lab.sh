#!/usr/bin/env bash
# Create an isolated Linux QA tree for authenticated master sessions only.
# Never replace the operator executable or modify a source checkout.
set -euo pipefail
[[ $(uname -s) == Linux && $EUID != 0 && $# == 1 && $1 == /* && ! -e $1 ]]
umask 077
dest=$1
mkdir "$dest"
git archive HEAD | tar -x -C "$dest"
cd "$dest"
git apply test/attended-lab.patch
npm ci --ignore-scripts --no-fund --no-audit
export CARGO_TARGET_DIR="$dest/target"
cargo build --locked --offline --release --manifest-path offline/Cargo.toml --bin bigip-offline --features attended-lab
install -Dm700 target/release/bigip-offline offline/bin/linux-x86_64/bigip-offline
sha256sum offline/bin/linux-x86_64/bigip-offline
