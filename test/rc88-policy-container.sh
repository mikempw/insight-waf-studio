#!/usr/bin/env bash
set -euo pipefail
test "$#" = 1
image=$(docker image inspect --format '{{.Id}}' "$1")
tar -cf - lib/*.mjs scripts/rc88-{install-policy,policy-check,admission}.mjs \
 test/{rc88-policy-container,rc64-disposition-fixture,rc58-review,rc59-pair,rc57-authority}.mjs |
 docker run --rm -i --network none --user 0:0 --read-only --tmpfs /home/node \
 --tmpfs /tmp --tmpfs /etc/insight-studio --entrypoint sh "$image" -ec \
 'mkdir /tmp/lab && cd /tmp/lab && tar -xf - && chmod 755 . lib scripts test &&
  chmod 644 lib/*.mjs test/*.mjs scripts/*.mjs && node test/rc88-policy-container.mjs'
