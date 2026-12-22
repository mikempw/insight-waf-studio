[ "$mode" = PTY ] && [[ "$first" == '17.5.1.6 0.0.25 nominal Standalone '* ]] || exit 80
unset LC_ALL
ready=$(tmsh -q show sys ready) || exit 80
for field in config license provision; do
 grep -Eq "^[[:space:]]*$field[[:space:]]+yes[[:space:]]*$" <<< "$ready" || exit 80
done
tmsh -q show sys failover | grep -q 'Failover active' || exit 80
levels=$(tmsh -q list sys provision level | awk '$1=="sys"{m=$3} $1=="level"&&$2!="none"{print m}' | sort | paste -sd,) || exit 81
[ "$levels" = asm,ltm ] || exit 81
empty=$(tmsh -q -c 'cd /;list net vlan recursive;list net self recursive;list ltm node recursive;list ltm pool recursive;list ltm virtual recursive;list ltm virtual-address recursive') && [ -z "$empty" ] || exit 82
base=$(awk '{print $5}' <<< "$first")
# Require exactly one known pool stanza. Preserve every other byte in the
# stream and compare against the pre-run hash before changing or deleting it.
owned(){
 local filtered
 filtered=$(tmsh -q -c 'cd /; list recursive' | awk -v label="$1" '
  /^ltm pool \/?Common\/rc48_pool \{$/ {n++; if(stage)exit 1; stage=1; next}
  stage==1 {if($0!="    description " label && $0!="    description \"" label "\"")exit 1; stage=2; next}
  stage==2 {if($0!="}")exit 1; stage=0; next}
  {print}
  END {if(n!=1 || stage)exit 1}' | digest) || return 1
 [ "$filtered" = "$base" ]
}
batch(){
 local result
 result=$(interactive_check "$@") && [ "$result" = CLEAN ]
}
same(){ local now; now=$(snapshot) && [ "$now" = "$1" ]; }
batch "${steps[0]}" && batch "${steps[0]}" "${steps[1]}" && same "$first" || exit 83
created=no
finish(){
 local rc=$?
 if [ "$created" = yes ]; then
  if owned maintenance_on; then
   tmsh -q -c "${steps[3]}" || exit 96
  fi
  owned maintenance_off && tmsh -q -c "${steps[1]}" || exit 97
 fi
 same "$first" || exit 98
 echo RESTORED
 exit "$rc"
}
trap finish EXIT
trap 'exit 99' HUP INT TERM
tmsh -q -c "${steps[0]}" || exit 84
created=yes
old=$(snapshot) && owned maintenance_off || exit 85
echo CREATED
batch "${steps[1]}" && same "$old" || exit 86
batch "${steps[2]}" && same "$old" || exit 87
batch "${steps[2]}" "${steps[3]}" && same "$old" || exit 88
echo VALIDATED
tmsh -q -c "${steps[2]}" || exit 89
changed=$(snapshot) && owned maintenance_on && [ "$old" != "$changed" ] || exit 90
echo MODIFIED
batch "${steps[3]}" && same "$changed" || exit 91
tmsh -q -c "${steps[3]}" && same "$old" || exit 92
echo INVERSE

# The VE performs a second real edit. Discard its reply locally and recover
# only after the previous exact post-image is observed twice. This models
# lost acknowledgement, not a TCP disconnect or a delayed commit.
batch "${steps[2]}" && same "$old" || exit 93
tmsh -q -c "${steps[2]}" >/dev/null 2>&1 || :
same "$changed" && owned maintenance_on && same "$changed" || exit 94
echo RECONCILED
batch "${steps[3]}" && same "$changed" || exit 95
tmsh -q -c "${steps[3]}" && same "$old" || exit 95
echo RECOVERED

# Exercise a real MCPD rejection after a committed prefix. Repeat the
# fixture create, which must fail because the pool already exists.
batch "${steps[2]}" && same "$old" || exit 100
tmsh -q -c "${steps[2]}" && same "$changed" || exit 101
reason=$(tmsh -q -c "${steps[0]}" 2>&1) && exit 102
[[ "$reason" =~ [0-9a-f]{8}:3: && "${reason,,}" == *"already exists"* && "$reason" == *rc48_pool* ]] || exit 103
same "$changed" && owned maintenance_on || exit 104
echo PREFIX_REJECTED
batch "${steps[3]}" && same "$changed" || exit 105
tmsh -q -c "${steps[3]}" && same "$old" || exit 106
echo PREFIX_RESTORED
