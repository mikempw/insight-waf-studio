unset LC_ALL
first=$(snapshot) || exit 70
[[ "$first" == '17.5.1.6 0.0.25 nominal Standalone '* ]] || exit 71
levels=$(tmsh -q list sys provision level | awk '$1=="sys"{m=$3} $1=="level"&&$2!="none"{print m}' | sort | paste -sd,) || exit 72
[ "$levels" = "$expected" ] || exit 73
empty=$(tmsh -q -c 'cd /;list net vlan recursive;list net self recursive;list ltm node recursive;list ltm pool recursive;list ltm virtual recursive;list ltm virtual-address recursive') && [ -z "$empty" ] || exit 74
listing=$(tmsh -q -c 'cd /; list recursive') || exit 75
[[ ! "$listing" =~ /Common/(Drafts/)?(qa_|(qa|site|fixed)\.example\.invalid) ]] || exit 76
[[ "$listing" != *qa_tenant* && "$listing" != *ASM_qa_* ]] || exit 76
unset listing
tmp=$(mktemp /var/tmp/rc46.XXXXXXXX) || exit 77
trap 'rm -f -- "$tmp"' EXIT
baseline(){
 local now
 now=$(tmsh -q -c 'cd /; list recursive' | digest) && [ "$now" = "$(awk '{print $5}' <<< "$first")" ]
}
cleanup(){
 local obj commands=''
 for obj in "${objects[@]}"; do commands+="delete $obj; "; done
 tmsh -q -c "$commands" >/dev/null 2>&1
}
finish(){
 local rc=$?
 trap '' HUP INT TERM
 if [ "$loaded" = yes ]; then cleanup || echo "CLEANUP_FAILED $idx"; fi
 rm -f -- "$tmp"
 [ "$(snapshot)" = "$first" ] && echo "RECOVERED $idx" || echo "DRIFT $idx"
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
  for delay in 1 2 3 5; do baseline && break; sleep "$delay"; done
 fi
 baseline || exit 89
 trap 'rm -f -- "$tmp"' EXIT
 echo "RESTORED $idx"
}
