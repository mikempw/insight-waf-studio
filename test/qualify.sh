#!/usr/bin/env bash
# Run from a clean checkout with no live device, identity or controller settings.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
unset ALLOW_INACTIVE_UPDATE ALLOW_INACTIVE_CREATE POLICY_SCHEMA_FILE ALLOW_NVD_SYNC REQUIRE_SANDBOX_PASS INVENTORY MANAGEMENT_FILE STUDIO_DATA TOKEN_FILE AUDIT_KEY_FILE STUDIO_AUTH_FILE SESSION_MINUTES \
  REPLAY_CONTROLLER REPLAY_TOKEN_FILE REPLAY_CA_FILE ALLOW_STAGE ALLOW_WORKSPACE_STAGE \
  ALLOW_GUIDED_REPLAY ALLOW_SANDBOX_TEST ALLOW_VE_PROVISIONING BIND PORT
if [[ $(uname -s) != Linux ]] || [[ ! -r /proc/swaps ]] || [[ $(wc -l </proc/swaps) -gt 1 ]]; then
  echo 'Use an isolated Linux test host with swap disabled.' >&2
  exit 1
fi
node -e "require('playwright')"
node --test test/*.test.mjs
tclsh test/evidence.tcl
(
  cd replay
  cargo fmt --check
  cargo test --locked
  cargo clippy --locked --all-targets -- -D warnings
  cargo build --release --locked
)
REPLAY_BIN="$PWD/replay/target/release/insight-replay" bash test/smoke.sh
node test/enterprise.cjs
node test/rc10.cjs
(
  dir=$(mktemp -d)
  pid=''
  cleanup(){
    if [[ -n $pid ]]; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
    rm -rf -- "$dir"
  }
  trap cleanup EXIT
  STUDIO_DATA="$dir" BIND=127.0.0.1 PORT=8011 node server.mjs >"$dir/server.log" 2>&1 &
  pid=$!
  for i in {1..100}; do
    kill -0 "$pid"
    if grep -q 'simulated fleet' "$dir/server.log"; then break; fi
    sleep .1
  done
  grep -q 'simulated fleet' "$dir/server.log"
  node test/wizard.cjs
  node test/recovery.cjs
  node test/rc11.cjs
  node test/rc13.cjs
  node test/browser.cjs
)
node test/performance.mjs
echo 'Local qualification passed. Live appliance and deployment checks remain open.'
