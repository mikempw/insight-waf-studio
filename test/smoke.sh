#!/bin/sh
set -eu
temp=$(mktemp -d)
pid=''
cleanup(){
  if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; fi
  rm -rf "$temp"
}
trap cleanup EXIT
umask 077
node --input-type=module -e "import {randomBytes} from 'node:crypto'; console.log(randomBytes(32).toString('hex'))" >"$temp/token"
TOKEN_FILE="$temp/token" STUDIO_DATA="$temp" INVENTORY="" PORT=8080 BIND=127.0.0.1 node server.mjs &
pid=$!
sleep 1
kill -0 "$pid"
node test/smoke.mjs "$temp/token"
