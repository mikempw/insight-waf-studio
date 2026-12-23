#!/usr/bin/env bash
set -euo pipefail
umask 077
cd -- "$(dirname -- "$0")"
[[ $(uname -sm) == 'Linux x86_64' ]] || { echo 'Use x86-64 Linux or Ubuntu on WSL2.' >&2; exit 1; }
[[ $PWD != /mnt/?/* ]] || { echo 'Extract into your WSL home directory, outside /mnt/c.' >&2; exit 1; }
[[ $# == 0 || ( $# == 1 && $1 == --lab ) ]] || { echo 'Usage: bash start-wsl.sh [--lab]' >&2; exit 1; }
if [[ -f SHA256SUMS ]]; then sha256sum --quiet --check SHA256SUMS; fi
node=./runtime/node
if [[ ! -x $node ]]; then node=$(command -v node || true); fi
[[ -x $node && "$("$node" -p 'process.versions.node.split(".")[0]')" == 24 ]] || { echo 'The complete package or Node.js 24 is required.' >&2; exit 1; }
[[ -d node_modules/ajv && -s public/offline-worker.js ]] || { echo 'Missing runtime components. Extract the entire package.' >&2; exit 1; }
settings=(PATH=/usr/bin:/bin HOME="$HOME" BIND=127.0.0.1 PORT=8027 STUDIO_DATA="$HOME/.local/share/insight-studio-rc27")
if [[ ${1:-} == --lab ]]; then
  [[ -x /usr/bin/ssh && -x /usr/bin/ssh-keygen && -x offline/bin/linux-x86_64/bigip-offline ]] || { echo 'OpenSSH client and the bundled Linux verifier are required.' >&2; exit 1; }
  echo 'Lab only · No device contact until you select Inspect in Studio.'
  read -rp 'BIG-IP lab SSH username: ' user
  [[ $user =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}$ ]] || { echo 'Invalid lab username.' >&2; exit 1; }
  read -rp "Dedicated SSH key path [$HOME/.ssh/bigip_lab]: " key
  read -rp "Verified known_hosts path [$HOME/.ssh/bigip_lab_known_hosts]: " pins
  key=$(realpath -e -- "${key:-$HOME/.ssh/bigip_lab}") || { echo "Dedicated key not found. Enter the full WSL path." >&2; exit 1; }
  pins=$(realpath -e -- "${pins:-$HOME/.ssh/bigip_lab_known_hosts}") || { echo "Verified host file not found. Enter the full WSL path." >&2; exit 1; }
  for f in "$key" "$pins"; do
    [[ -O $f && -f $f && -r $f && $f =~ ^/[a-zA-Z0-9_./-]+$ && $f != /mnt/?/* ]] || { echo 'Use owned WSL files at simple absolute paths.' >&2; exit 1; }
    (( (8#$(stat -c %a -- "$f") & 077) == 0 )) || { echo 'Restrict the dedicated identity and pin file to the owner (chmod 600).' >&2; exit 1; }
  done
  host=$(awk '
    /^[[:space:]]*(#|$)/ {next}
    NF<3 || (host && $1!=host) {exit 1}
    {host=$1}
    END {if (!host) exit 1; print host}
  ' "$pins") || { echo 'Use a dedicated known_hosts file with one verified literal IPv4 address.' >&2; exit 1; }
  "$node" -e 'process.exit(require("node:net").isIPv4(process.argv[1]) ? 0 : 1)' -- "$host" || { echo 'Expected one literal IPv4 lab address.' >&2; exit 1; }
  /usr/bin/ssh-keygen -F "$host" -f "$pins" >/dev/null
  printf 'Pinned lab VE · %s\n' "$host"
  /usr/bin/ssh-keygen -l -f "$pins"
  settings+=(STUDIO_VERIFY_VE=yes VE_HOST="$host" VE_USER="$user" VE_KEY="$key" VE_PINS="$pins")
fi
echo 'Open http://127.0.0.1:8027 in Windows. Keep the Studio token local. Press Ctrl+C to stop.'
exec env -i "${settings[@]}" "$node" server.mjs
