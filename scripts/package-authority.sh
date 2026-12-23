#!/usr/bin/env bash
# Export only named, committed runtime files into a fresh directory.
set -euo pipefail
test "$#" = 1
ref=$(git rev-parse --verify HEAD)
out=$(realpath -m -- "$1")
mkdir -- "$out"
bundle(){
 local name=$1
 shift
 git archive --format=tar --prefix="$name/" "$ref" -- "$@" | gzip -n > "$out/$name.tar.gz"
}
bundle insight-authority scripts/authority-service.mjs deploy/insight-authority.service \
 lib/{authority-approvals,authority-archive,authority-service,disposition-broker,execution-journal,incident-audit,incident-retirement,incident-review,journal-extensions,journal-integrity,rc47-readiness,recovery-proof,requalification}.mjs \
 RC75.md RC75-APPROVALS.md
bundle insight-authority-proxy scripts/authority-proxy.mjs deploy/insight-authority-proxy.service RC75-PROXY.md
cd "$out"
printf '%s\n' "$ref" > REVISION
sha256sum REVISION *.tar.gz > SHA256SUMS
