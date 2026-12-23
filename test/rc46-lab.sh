unset LC_ALL
first=$(snapshot) || exit 70
[[ "$first" == '17.5.1.6 0.0.25 nominal Standalone '* ]] || exit 71
levels=$(tmsh -q list sys provision level | awk '$1=="sys"{m=$3} $1=="level"&&$2!="none"{print m}' | sort | paste -sd,) || exit 72
[ "$levels" = "$expected" ] || exit 73
empty=$(tmsh -q -c 'cd /;list net vlan recursive;list net self recursive;list ltm node recursive;list ltm pool recursive;list ltm virtual recursive;list ltm virtual-address recursive') && [ -z "$empty" ] || exit 74
listing=$(tmsh -q -c 'cd /; list recursive') || exit 75
[[ ! "$listing" =~ Common/(Drafts/)?(qa_|(qa|site|fixed)\.example\.invalid) ]] || exit 76
[[ "$listing" != *qa_tenant* && "$listing" != *ASM_qa_* ]] || exit 76
# Only expose object families on drift. Never transmit configuration bodies.
summarize(){
 awk '/^[^ \t}]/ {kind=$1" "$2} {print kind,length($0)}'
}
report_delta(){
 local after
 after=$(tmsh -q -c 'cd /; list recursive') || return
 diff <(summarize <<< "$listing") <(summarize <<< "$after") |
  awk '/^[<>] [a-z-]+ [a-z0-9-]+ [0-9]+$/ {print "DELTA",toupper($2),toupper($3)}' | sort -u | head -8
}
tmp=$(mktemp /var/tmp/rc46.XXXXXXXX) || exit 77
trap 'rm -f -- "$tmp"' EXIT
baseline(){
 local now
 now=$(tmsh -q -c 'cd /; list recursive' | digest) && [ "$now" = "$(awk '{print $5}' <<< "$first")" ]
}
# Only reconcile generated profiles when the full delta is accounted
# for by exact names derived from successfully loaded policy declarations.
reconcile_asm(){
 local obj name filtered names='' owned='' current
 [ -z "$(tmsh -q list asm policy)" ] || return 1
 current=$(tmsh -q -c 'cd /; list recursive') || return 1
 for obj in "${objects[@]}"; do
  [[ "$obj" == 'asm policy /Common/qa_'* ]] || continue
  name=${obj##*/}
  [[ "$name" =~ ^qa_[a-zA-Z0-9_]+$ ]] || return 1
  if grep -Fqx "security bot-defense asm-profile Common/ASM_$name {" <<< "$current"; then
   names+=" Common/ASM_$name"
   owned+=" $name"
  fi
 done
 [ -n "$owned" ] || return 1
 filtered=$(awk -v names="$names" '
   BEGIN { count=split(names,ids," "); for(i=1;i<=count;i++) allowed[ids[i]]=1 }
   $1=="security" && $2=="bot-defense" && $3=="asm-profile" && allowed[$4] { hide=1; n++ }
   !hide {print}
   hide && /^}$/ {hide=0}
   END {if(n!=count || hide)exit 1}' <<< "$current" | digest) || return 1
 [ "$filtered" = "$(awk '{print $5}' <<< "$first")" ] || return 1
 for name in $owned; do
  tmsh -q create asm policy "/Common/$name" active blocking-mode enabled policy-builder disabled encoding utf-8 || return 1
  if ! tmsh -q publish asm policy "/Common/$name"; then
   tmsh -q delete asm policy "/Common/$name"
   return 1
  fi
  sleep 4
  tmsh -q delete asm policy "/Common/$name" || return 1
 done
 sleep 3
 baseline
}
cleanup(){
 local obj commands=''
 for obj in "${objects[@]}"; do commands+="delete $obj; "; done
 tmsh -q -c "$commands" >/dev/null 2>&1
}
finish(){
 local rc=$?
 trap '' HUP INT TERM
 if [ "$loaded" = yes ]; then
  if ! cleanup; then
   rm -f -- "$tmp"
   echo "CLEANUP_FAILED $idx"
   exit 91
  fi
 fi
 rm -f -- "$tmp"
 [ "$(snapshot)" = "$first" ] && echo "RECOVERED $idx" || { report_delta; echo "DRIFT $idx"; }
 exit "$rc"
}
exercise(){
 idx=$1
 local sha=$2 body=$3 response obj
 shift 3
 objects=("$@")
 loaded=no
 trap finish EXIT
 trap 'exit 80' HUP INT TERM
 printf %s "$body" | base64 -d > "$tmp" && [ "$(digest < "$tmp")" = "$sha" ] || exit 81
 if grep -q '@EPHEMERAL@' "$tmp"; then
   local secret
   secret=$(openssl rand -hex 24) && [[ "$secret" =~ ^[a-f0-9]{48}$ ]] || exit 81
   local template
   template=$(cat "$tmp") || exit 81
   printf '%s\n' "${template/@EPHEMERAL@/$secret}" > "$tmp" || exit 81
   unset secret
 fi
 response=$(tmsh -q load sys config verify merge file "$tmp" 2>&1) || exit 82
 [[ ! "${response,,}" =~ warning|error|invalid:|denied|fail: ]] || exit 83
 baseline || exit 84
 response=$(tmsh -q load sys config merge file "$tmp" 2>&1) || exit 85
 loaded=yes
 [[ ! "${response,,}" =~ warning|error|invalid:|denied|fail: ]] || exit 86
 local query=''
 for obj in "${objects[@]}"; do query+="list $obj; "; done
 response=$(tmsh -q -c "$query" 2>&1) || exit 87
 for obj in "${objects[@]}"; do
  local key=${obj##* } kind=${obj% *}
  # Match declarations, never a reference inside another object's body.
  local short=${key##*/}
  grep -Eq "^${kind} (/Common/|Common/)?${short//./[.]} [{]" <<< "$response" || exit 87
 done
 # Wait for ASM's background publisher before removing the parent.
 if grep -q '^asm policy ' "$tmp"; then sleep 3; fi
 cleanup || exit 88
 loaded=no
 if grep -q '^asm policy ' "$tmp"; then
  sleep 2
  if ! baseline; then
   sleep 2
   if ! baseline; then
    # The ASM worker can finish a publication after the delete. Allow
    # two reconciliation passes, each with a fresh full delta check.
    reconcile_asm || { sleep 5; baseline || reconcile_asm || exit 89; }
   fi
  fi
 fi
 baseline || exit 89
 trap 'rm -f -- "$tmp"' EXIT
 echo "RESTORED $idx"
}
