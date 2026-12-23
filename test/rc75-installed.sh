#!/usr/bin/env bash
# Run from repository root. Never install test credentials on the controller.
set -euo pipefail
umask 077
test "$#" = 1
image=$(docker image inspect --format '{{.Id}}' "$1")
temp=$(mktemp -d)
trap 'rm -rf -- "$temp"' EXIT
mkdir "$temp/scripts"
cp -r lib "$temp/"
cp scripts/authority-{proxy,service,exchange}.mjs "$temp/scripts/"
cp test/rc75-installed.mjs "$temp/"
for name in localhost controller.test; do
 openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj "/CN=$name" -addext "subjectAltName=DNS:$name" \
  -keyout "$temp/$name.key" -out "$temp/$name.crt" 2>/dev/null
done
tar -C "$temp" -cf - . | docker run --rm -i --network none --user 0:0 \
 --read-only --tmpfs /run --tmpfs /etc/insight-studio --tmpfs /var/lib/insight-authority \
 --tmpfs /tmp --entrypoint sh "$image" -ec \
 'mkdir /tmp/lab && cd /tmp/lab && tar -xf - && chmod 755 . lib scripts && chmod 644 lib/*.mjs scripts/*.mjs && node rc75-installed.mjs'
