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
cp scripts/rc88-{enrollment,install-policy}.mjs scripts/authority-{proxy,service,exchange}.mjs "$temp/scripts/"
cp test/rc75-installed.mjs "$temp/"
for name in localhost controller.test; do
 openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj "/CN=$name" -addext "subjectAltName=DNS:$name" \
  -keyout "$temp/$name.key" -out "$temp/$name.crt" 2>/dev/null
done
opts=()
if [ "${RC76_PROVIDER:-}" = 1 ]; then
 mkdir "$temp/test"
 cp test/rc76-installed.mjs test/rc76-listener.py "$temp/"
 cp test/{rc64-disposition-fixture,rc58-review,rc59-pair,rc57-authority}.mjs "$temp/test/"
 cp scripts/approval-{peer.py,provider.mjs} "$temp/scripts/"
 printf '%s\n' 'root:x:0:0::/root:/bin/sh' 'insight-provider:x:2005:2005::/:/bin/false' 'insight-authority:x:2001:2001::/:/bin/false' > "$temp/passwd"
 chmod 644 "$temp/passwd" "$temp/scripts/approval-peer.py"
 py=$(readlink -f /usr/bin/python3)
 stdlib=$(/usr/bin/python3 -I -S -c 'import os;print(os.path.dirname(os.__file__))')
 expat=$(ldd "$py" | awk '/libexpat.so.1 / { print $3 }')
 opts=(--tmpfs /var/lib/insight-provider -e RC76_PROVIDER=1
  -v "$temp/passwd:/etc/passwd:ro" -v "$py:/usr/bin/python3:ro"
  -v "$stdlib:$stdlib:ro" -v "$expat:/usr/lib/$(uname -m)-linux-gnu/libexpat.so.1:ro")
fi
tar -C "$temp" -cf - . | docker run "${opts[@]}" --rm -i --network none --user 0:0 \
 --read-only --tmpfs /run --tmpfs /etc/insight-studio --tmpfs /var/lib/insight-authority \
 --tmpfs /tmp --entrypoint sh "$image" -ec \
 'mkdir /tmp/lab && cd /tmp/lab && tar -xf - && chmod 755 . lib scripts && chmod 644 lib/*.mjs scripts/*.mjs && node rc75-installed.mjs'
