#!/usr/bin/env bash
# Avoid including checkout-specific rustflags in Cargo's crate metadata hash.
set -eu
exec "$@" "--remap-path-prefix=$STUDIO_SOURCE=/studio" "--remap-path-prefix=$CARGO_HOME=/cargo" "--remap-path-prefix=$CARGO_TARGET_DIR=/build"
