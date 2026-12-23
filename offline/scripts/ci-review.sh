#!/bin/sh
# A nonzero exit requires attention. Review reports may contain object names.
set -eu
umask 077
tool="${BIGIP_OFFLINE_BIN:-./bin/linux-x86_64/bigip-offline}"
case "${1-}" in
    transaction|merge|compare) ;;
    *) echo "Usage: ci-review.sh transaction|merge|compare BASE PROPOSAL [options]" >&2; exit 3 ;;
esac
exec "$tool" "$@" --change-report
