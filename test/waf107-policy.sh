# One standalone row 10 policy. Validation of the declaration is read-only.
# Direct TMSH creates the policy. Do not stage an ASM create on the PTY,
# which can leak an ASM-generated BOT profile even after a discard.
finish(){
 local rc=$?
 trap - EXIT
 trap '' HUP INT TERM
 # An authorized creation includes one guarded emergency unwind. Never
 # repeat an uncertain delete or adopt drift as a new baseline.
 if [[ $loaded = yes ]];then reverse_once || rc=97;fi
 if [[ $loaded != no ]] || ! baseline;then rc=98;fi
 rm -f -- "$tmp" && [[ ! -e "$tmp" && ! -L "$tmp" ]] || rc=99
 exit "$rc"
}
loaded=no
stable=no
reconciled=no
tmp=$(mktemp /var/tmp/studio-guard.XXXXXXXX) || exit 78
trap finish EXIT
trap 'exit 96' HUP INT TERM
printf '%s' "$payload" | base64 -d >"$tmp" && fixed_file && nominal && baseline || exit 80
response=$(tmsh -q load sys config verify merge file "$tmp" 2>&1) || exit 81
[[ ! "${response,,}" =~ warning|error|invalid:|denied|fail: ]] && baseline || exit 82
echo 'VERIFIED POLICY'
approved CREATE && baseline && nominal && fixed_file || exit 83
loaded=yes
response=$(tmsh -q -c "$create" 2>&1) || exit 84
[[ ! "${response,,}" =~ warning|error|invalid:|denied|fail: ]] || exit 85
sleep 19 && stable_post || exit 86
mode=$(inspect_mode107) || exit 87
case "$mode" in
 'MODE disabled transparent') want=disabled ;;
 'MODE enabled blocking') want=enabled ;;
 *) exit 87 ;;
esac
readback "$want" >/dev/null && check_inverse && nominal || exit 88
echo "$mode"
echo 'INVERSE CLEAN'
approved REMOVE && retained && nominal && readback "$want" >/dev/null || exit 89
reverse_once || exit 90
echo "RESTORED $reconciled"
