[ "$mode" = PTY ] && [[ "$first" == "17.5.1.6 0.0.25 "* ]] || exit 80
unset LC_ALL
empty=$(tmsh -q -c 'cd /; list ltm node recursive; list ltm pool recursive; list ltm virtual recursive') && [ -z "$empty" ] || exit 81
tmp=$(mktemp /var/tmp/rc45.XXXXXXXX) || exit 82
trap 'rm -f -- "$tmp"' EXIT
printf '%s\n' 'ltm node /Common/rc45_node { address 192.0.2.81 }' 'ltm node /Common/rc45_duplicate { address 192.0.2.81 }' > "$tmp" || exit 83
reply=$(tmsh load sys config verify merge file "$tmp" 2>&1) && exit 84
code=$(printf '%s\n' "$reply" | grep -Eio '[0-9a-f]{8}:3:' | cut -d: -f1 | sort -u)
[[ "$code" =~ ^[0-9a-f]{8}$ ]] || exit 85
[ "$code" = 0107176c ] || exit 85
echo "DUPLICATE $code"
sed -i '2s/192.0.2.81/192.0.2.82/' "$tmp" || exit 85
reply=$(tmsh load sys config verify merge file "$tmp" 2>&1) || exit 85
[[ ! "${reply,,}" =~ error|warning|fail|invalid|denied ]] || exit 85
echo CORRECTED
[ "$(snapshot)" = "$first" ] || exit 86
check_batch(){ local result; result=$(interactive_check "$@"); [ "$result" = CLEAN ] || { echo "$result"; return 1; }; }
check_batch "${steps[@]:0:2}" || exit 87
echo FORWARD
check_batch "${steps[@]}" || exit 88
echo COMBINED
[ "$(snapshot)" = "$first" ] || exit 89

# One fixed, non-listening fixture. Check each prefix before any write.
check_batch "${steps[0]}" "${steps[3]}" || exit 89
[ "$(snapshot)" = "$first" ] || exit 89
cleanup() {
  if [ "$pool" = yes ]; then tmsh -q -c "${steps[2]}" || return 1; pool=no; fi
  if [ "$node" = yes ]; then tmsh -q -c "${steps[3]}" || return 1; node=no; fi
}
node=no
pool=no
finish() {
  rc=$?
  cleanup && rm -f -- "$tmp" && [ "$(snapshot)" = "$first" ] || exit 97
  echo RESTORED
  exit "$rc"
}
trap finish EXIT
trap 'exit 99' HUP INT TERM
tmsh -q -c "${steps[0]}" || exit 90
node=yes
check_batch "${steps[3]}" || exit 91
tmsh -q -c "${steps[1]}" || exit 92
pool=yes
tmsh -q list ltm node /Common/rc45_node address | grep -Fq 'address 192.0.2.81' || exit 93
tmsh -q list ltm pool /Common/rc45_pool members | grep -Eq 'rc45_node:(8443|pcsync-https)' || exit 94
echo APPLIED
check_batch "${steps[@]:2}" || exit 95
echo INVERSE
cleanup || exit 96
