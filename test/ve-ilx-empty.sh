# Only for an empty Common partition in the reserved standalone fixture.
# A config fingerprint alone cannot detect leftover workspace archives.
set -eu
before=$(snapshot)
[[ "$before" == "17.5.1.6 0.0.25 nominal Standalone "* ]] || exit 71
unset LC_ALL
empty_common(){
  tmsh -q show sys failover | grep -q '^Failover active' || return 1
  tmsh -q list sys provision ilx level | grep -q 'level nominal' || return 1
  tmsh -q show sys provision | awk '$1=="ilx" && $2+$3+$4+$5>0 {ok=1} END{exit !ok}' || return 1
  local listing root=/var/ilx/workspaces/Common
  listing=$(tmsh -q list ilx workspace one-line 2>&1) && [[ -z "$listing" ]] || return 1
  listing=$(tmsh -q list ilx plugin one-line 2>&1) && [[ -z "$listing" ]] || return 1
  [[ -d "$root" && ! -L "$root" && -d "$root/archive" && ! -L "$root/archive" ]] || return 1
  listing=$(tmsh -q list ilx workspace archive 2>&1) && [[ -z "$listing" ]] || return 1
  listing=$(find "$root" -mindepth 1 ! -path "$root/archive" -print -quit) && [[ -z "$listing" ]] || return 1
}
empty_common || exit 72
[[ "$(snapshot)" == "$before" ]] || exit 73
empty_common || exit 74
echo EMPTY_COMMON
