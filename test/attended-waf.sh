# Only the two pinned RC.46 declarations, on the isolated ASM + LTM VE.
# This subshell inherits the controller's writer lock and fixed inverse.
unset LC_ALL
same(){ local now; now=$(snapshot) && [[ "$now" = "$1" ]]; }
unchanged_files(){
 local files
 files=$(sha256sum /config/bigip.conf /config/bigip_base.conf | digest) &&
  [[ $files = "$saved" ]] && check_lock
}
no_policies(){
 local policies
 policies=$(tmsh -q list asm policy) && [[ -z $policies ]]
}
baseline(){
 expected=$first
 unchanged_files && no_policies && guard_submission
}
approved(){
 local verb
 IFS= read -r -t 30 -u 3 verb && [[ "$verb" = "$1" ]]
}
first=$(snapshot) || exit 70
[[ "$first" = "17.5.1.6 0.0.25 nominal Standalone $running "* ]] || exit 71
levels=$(tmsh -q list sys provision level | awk '$1=="sys"{m=$3} $1=="level"&&$2!="none"{print m}' | sort | paste -sd,) || exit 72
[[ "$levels" = asm,ltm ]] && baseline || exit 73
empty=$(tmsh -q -c 'cd /; list net vlan recursive; list net self recursive; list ltm node recursive; list ltm pool recursive; list ltm virtual recursive; list ltm virtual-address recursive') &&
 [[ -z $empty ]] || exit 74
listing=$(tmsh -q -c 'cd /; list recursive') || exit 75
[[ ! $listing =~ Common/(Drafts/)?qa_ && $listing != *ASM_qa_* ]] || exit 76
unset listing
reverse=()
for obj in "${objects[@]}";do
 tmsh -q -c "list ${obj% *}" >/dev/null || exit 77
 reverse+=("delete $obj")
done

# Check the whole raw configuration outside the exact fixture. Only the
# implicit virtual address and the ASM-generated profile can accompany it.
owned(){
 local rest
 rest=$(tmsh -q -c 'cd /; list recursive' | awk -v detached="$detached" '
 BEGIN{
  fixture["ltm virtual Common/qa_service"]=1
  fixture["ltm policy Common/qa_enforce"]=1
  fixture["asm policy Common/qa_guard"]=1
  fixture["ltm pool Common/qa_pool"]=1
  fixture["ltm profile server-ssl Common/qa_guard_tls"]=1
  fixture["ltm node Common/qa_a"]=1
  fixture["ltm node Common/qa_b"]=1
  fixture["ltm virtual-address Common/198.51.100.91"]=0
  if(detached=="yes"){
   for(k in fixture)if(k!="asm policy Common/qa_guard")delete fixture[k]
  }
  fixture["security bot-defense asm-profile Common/ASM_qa_guard"]=0
 }
 /^[^[:space:]}]/ {
  if(skip)exit 1
  key=$0
  sub(/ \{( \})?$/,"",key)
  sub(/ \/Common\//," Common/",key)
  if(key in fixture){
   if(++seen[key]!=1)exit 1
   skip=($0 !~ / \{ \}$/)
   next
  }
 }
 skip {if($0=="}")skip=0;next}
 {print}
 END{
  if(skip)exit 1
  for(key in fixture)if(fixture[key] && seen[key]!=1)exit 1
 }' | digest) && [[ $rest = "$running" ]]
}
mode_is(){
 local actual
 actual=$(tmsh -q list asm policy /Common/qa_guard blocking-mode) || return 1
 # TMOS whitespace can differ from synthetic list output. Parse the
 # complete response once, including the exact identity of the object.
 awk -v want="$1" '
   NR==1 && NF==4 && $1=="asm" && $2=="policy" &&
    ($3=="qa_guard" || $3=="Common/qa_guard" || $3=="/Common/qa_guard") && $4=="{" {next}
   NR==2 && NF==2 && $1=="blocking-mode" && $2==want {next}
   NR==3 && NF==1 && $1=="}" {next}
   {exit 1}
   END {if(NR!=3)exit 1}' <<< "$actual" || {
    shape ASM <<< "$actual"
    echo "SHAPE ASM expected $1"
    return 1
   }
}
# A failure can report syntax and the fixed fixture names only.
shape(){
 local kind=$1
 awk -v kind="$kind" '
 kind=="ASM" || /qa_guard|qa_enforce|websecurity|blocking-mode|policy |^ +asm / {
  s="SHAPE " kind
  for(i=1;i<=NF;i++)
   s=s" "($i~/^((\/?Common\/)?(qa_guard|qa_enforce|websecurity)|asm|ltm|policy|blocking-mode|enable|enabled|disabled|active|inactive|policy-type|security|encoding|utf-8|policy-builder|\{|\})$/?$i:"_")
  print s
 }'
}
readback(){
 local obj body short
 for obj in "${objects[@]}";do
  body=$(tmsh -q -c "list $obj") || return 1
  short=${obj##*/}
  grep -Eq "^${obj% *} (/Common/|Common/)?$short [{]" <<< "$body" || return 1
  case "$obj" in
   'ltm virtual '*)
    grep -Eq '^[[:space:]]+(/?Common/)?qa_enforce [{]' <<< "$body" &&
     grep -Eq '^[[:space:]]+(/?Common/)?websecurity [{]' <<< "$body" || { shape VIRTUAL <<< "$body"; return 1; } ;;
   'ltm policy '*)
    grep -Eq '^[[:space:]]+policy (/?Common/)?qa_guard$' <<< "$body" || { shape POLICY <<< "$body"; return 1; } ;;
  esac
 done
 mode_is "$1" || return 1
 owned
}
restore(){
 # A failure during deletion is uncertain. Never replay the delete batch.
 unchanged_files && owned || return 1
 loaded=uncertain
 cleanup || return 1
 sleep 3
 if ! baseline;then
  sleep 3
  if ! baseline;then
   # Use the RC.46 parent lifecycle only if the exact generated profile
   # explains all drift and no ASM policy remains. Never delete BOT directly.
   unchanged_files && no_policies && reconcile_asm >/dev/null || return 1
  fi
 fi
 baseline && sleep 2 && baseline || return 1
 loaded=no
}
tmp=$(mktemp /var/tmp/studio-guard.XXXXXXXX) || exit 78
loaded=no
finish(){
 local rc=$?
 trap - EXIT
 trap '' HUP INT TERM
 if [[ $loaded = yes ]];then restore || rc=97;fi
 if [[ $loaded = no ]] && ! baseline;then
  unchanged_files && no_policies && reconcile_asm >/dev/null || rc=98
 fi
 if [[ $loaded != no ]] || ! baseline;then rc=98;fi
 rm -f -- "$tmp" || rc=99
 exit "$rc"
}
trap finish EXIT
trap 'exit 96' HUP INT TERM
full=("${objects[@]}")
for id in 32 44 create 32;do
 (( SECONDS < 250 )) || exit 79
 index=0;mode=enabled;detached=no
 baseline || exit 81
 if [[ $id = create ]];then
  mode=disabled;detached=yes
  objects=("${remove#delete }")
  # Staging a create in a PTY left an ASM-generated BOT profile even
  # before a commit. Validate the equivalent declaration without staging.
  printf '%s' "${blobs[1]}" | base64 -d | sed -n '2p' >"$tmp" || exit 80
  [[ "$(digest <"$tmp")" = "$declaration" ]] || exit 80
  response=$(tmsh -q load sys config verify merge file "$tmp" 2>&1) || exit 82
 else
  # 44 is a negative control. It requests disabled, but this build
  # reported enabled. Never count it as a successful transparent policy.
  [[ $id != 44 ]] || index=1
  objects=("${full[@]}")
  printf '%s' "${blobs[index]}" | base64 -d >"$tmp" &&
   [[ $(digest <"$tmp") = "${hashes[index]}" ]] || exit 80
  response=$(tmsh -q load sys config verify merge file "$tmp" 2>&1) || exit 82
 fi
 reverse=()
 for obj in "${objects[@]}";do reverse+=("delete $obj");done
 [[ ! "${response,,}" =~ warning|error|invalid:|denied|fail: ]] && baseline || exit 83
 echo "VERIFIED $id"
 approved LOAD && baseline || exit 84
 loaded=yes
 if [[ $id = create ]];then
  response=$(tmsh -q -c "$create" 2>&1) || exit 85
 else
  response=$(tmsh -q load sys config merge file "$tmp" 2>&1) || exit 85
 fi
 [[ ! "${response,,}" =~ warning|error|invalid:|denied|fail: ]] || exit 86
 # Let the background publisher and unreachable fixture monitors settle.
 sleep 6
 if [[ $id = 44 ]];then
  sleep 5
 fi
 readback "$mode" || exit 87
 # Allow the ASM writer to complete before requesting a full JSON export.
 sleep 8
 check_export "$mode" || { rc=$?; echo "SHAPE ASM EXPORT_$rc"; exit 93; }
 # Wait for initial state changes inside the owned fixture only. Every
 # surrounding object, both saved files and the boot must remain identical.
 # Once stable, no subsequent drift is permitted.
 unchanged_files || exit 101
 prior=$(snapshot) || exit 102
 stable=no
 for poll in 1 2 3 4 5;do
  sleep 2
  owned && unchanged_files || exit 103
  expected=$(snapshot) || exit 104
  if [[ "$expected" = "$prior" ]];then stable=yes;break;fi
  prior=$expected
 done
 [[ $stable = yes ]] && guard_submission || exit 88
 validation=$(interactive_check "${reverse[@]}") && [[ $validation = CLEAN ]] || exit 89
 guard_submission && readback "$mode" || exit 90
 if [[ $id = 44 ]];then echo "MISMATCH disabled enabled";else echo "READBACK $mode";fi
 approved REMOVE && guard_submission && unchanged_files || exit 91
 restore || exit 92
 echo "RESTORED $id"
done
