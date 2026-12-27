#!/usr/bin/env bash
# Rebuild with Node 24 and GNU tar on Linux x86-64. No controller data or
# local enrollment goes into this archive.
set -euo pipefail
cd "$(dirname "$0")/.."
test "$#" = 1 || { echo 'usage: bash scripts/package-operator.sh OUTPUT.tar.gz' >&2;exit 2; }
node --input-type=module -e "import {qualification} from './lib/live-qualification.mjs';if(!qualification().ready)throw Error('Check paired evidence and native binary')"
node --input-type=module -e "import {planQualification} from './lib/plan-qualification.mjs';if(!planQualification())throw Error('Check the verified-plan operator and paired evidence')"
manifest=$(node scripts/operator-files.mjs)
mapfile -t files <<< "$manifest"
for file in "${files[@]}";do test -f "$file" && test ! -L "$file" || exit 1;done
set -o noclobber
tar --format=gnu --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --mode='u+rwX,go+rX,go-w' \
 --transform='s,^,Studio-Operator-1.0/,' -cf - "${files[@]}" | gzip -n >"$1"
sha256sum "$1"
