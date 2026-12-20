# Executed by bash on the explicitly selected standalone lab only.
set -o pipefail
umask 077
export LC_ALL=C
command -v tmsh >/dev/null && command -v sha256sum >/dev/null || exit 70
digest() { sha256sum | awk '{print $1}'; }
scoped_ltm() {
  # If no LTM objects are visible, include one real read-only system field
  # so strict parsing has a nonempty, fingerprinted appliance baseline.
  local listing
  listing=$(tmsh -q -c 'cd /; list ltm node recursive; list ltm pool recursive; list ltm virtual recursive' 2>/dev/null && printf '.') || return 1
  if [ "$listing" = . ]; then
    tmsh -q list sys global-settings hostname 2>/dev/null
  else
    printf '%s' "${listing%.}"
  fi
}
snapshot() {
  version_report=$(tmsh -q show sys version 2>/dev/null) || return 1
  version=$(printf '%s\n' "$version_report" | awk '$1=="Version"{print $2}') || return 1
  build=$(printf '%s\n' "$version_report" | awk '$1=="Build"{print $2}') || return 1
  [[ "$version" =~ ^[0-9]+([.][0-9]+){1,3}$ && "$build" =~ ^[0-9]+([.][0-9]+)*$ ]] || return 1
  provision=$(tmsh -q list sys provision ltm level 2>/dev/null | awk '$1=="level"{print $2}') || return 1
  case "$provision" in nominal|minimum|dedicated) ;; *) return 1;; esac
  state=$(tmsh -q show cm sync-status 2>/dev/null | awk '$1=="Status"||$1=="Status:"{print $2}') || return 1
  [ "$state" = Standalone ] || return 1
  all=$(tmsh -q -c 'cd /; list recursive' 2>/dev/null | digest) || return 1
  ltm=$(scoped_ltm | digest) || return 1
  network=$(tmsh -q -c 'cd /; list net vlan recursive; list net route-domain recursive; list net self recursive' 2>/dev/null | digest) || return 1
  printf '%s %s %s %s %s %s %s\n' "$version" "$build" "$provision" "$state" "$all" "$ltm" "$network"
}
