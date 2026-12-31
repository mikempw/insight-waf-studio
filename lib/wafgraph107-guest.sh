# Exact projected two-step attachment. The ASM parent is created once on
# an empty isolated target. Never submit a PTY create, delete a generated
# profile directly or retry an uncertain removal.
exec 3<&0 </dev/null
unset LC_ALL
[[ $mode = PTY && $first == '17.5.1.6 0.0.25 nominal Standalone '* ]] || exit 70
[[ $create = 'create asm policy /Common/qa_guard active policy-type security blocking-mode disabled policy-builder disabled encoding utf-8' &&
   $remove = 'delete asm policy /Common/qa_guard' ]] || exit 70
same(){ local now; now=$(snapshot) && [[ "$now" = "$1" ]]; }
waft_saved(){ sha256sum /config/bigip.conf /config/bigip_base.conf | digest; }
waft_ready(){
 local files empty
 files=$(waft_saved) && [[ "$files" = "$saved" ]] &&
  tmsh -q show sys mcp-state | grep -w full-config-load-succeed >/dev/null &&
  tmsh -q list cm device one-line | awk 'END{exit NR!=1 || $1!="cm" || $2!="device" || NF<4}' &&
  tmsh -q list sys provision level | awk '
   /^sys provision / {if(inside||NF!=4||$4!="{"||seen[$3]++)exit 1; module=$3;inside=1;got=0;next}
   $1=="level" {if(!inside||NF!=2||got++||$2!=((module=="asm"||module=="ltm")?"nominal":"none"))exit 1;next}
   $1=="}"&&NF==1 {if(!inside||!got)exit 1;inside=0;next}
   NF {exit 1}
   END{if(inside||seen["asm"]!=1||seen["ltm"]!=1||seen["apm"]!=1)exit 1}' &&
  if [[ $expected = "$original" ]];then
   empty=$(tmsh -q -c 'cd /; list net vlan recursive; list net self recursive; list ltm node recursive; list ltm pool recursive; list ltm virtual recursive; list ltm virtual-address recursive') &&
   [[ -z $empty ]]
  else
   empty=$(tmsh -q -c 'cd /; list net vlan recursive; list net self recursive') && [[ -z $empty ]]
  fi && guard_submission
}
waft_absent(){
 local policies
 [[ $expected = "$original" ]] &&
  policies=$(tmsh -q list asm policy) && [[ -z $policies ]] &&
  tmsh -q -c 'cd /; list recursive' | awk '/Common\/(Drafts\/)?qa_|ASM_qa_|^asm policy /{exit 1}{print}' |
   digest | grep -Fx "$running" >/dev/null && waft_ready
}
# Remove only one policy and the optional same-name generated profile
# from the comparison. Full raw bytes of both remain in the postimage.
waft_owned(){
 local rest body changed_root changed_peers
 read -r changed_root changed_peers <<< "${changed#*Standalone }"
 [[ $expected = "$changed" && $changed == '17.5.1.6 0.0.25 nominal Standalone '* &&
    $changed_root =~ ^[0-9a-f]{64}$ && $changed_root != "$running" && $changed_peers = "$peers" ]] || return 1
 body=$(tmsh -q -c 'list asm policy /Common/qa_guard') &&
  awk 'NR==1&&NF>=4&&$1=="asm"&&$2=="policy"&&$3~/^(\/?Common\/)?qa_guard$/&&$4=="{"{ok=1;next}
    /^[^[:space:]}]/{exit 1} END{if(!ok)exit 1}' <<< "$body" || return 1
 rest=$(tmsh -q -c 'cd /; list recursive' | awk '
  skip {if($0=="}")skip=0;else if($0!~/^[[:space:]]/)exit 1;next}
  /^asm policy \/?Common\/qa_guard \{( \})?$/ {if(++policy!=1)exit 1;skip=($0 !~ / \{ \}$/);next}
  /^security bot-defense asm-profile \/?Common\/ASM_qa_guard \{( \})?$/ {if(++bot!=1)exit 1;skip=($0 !~ / \{ \}$/);next}
  /Common\/(Drafts\/)?qa_|ASM_qa_|^asm policy /{exit 1}
  {print}
  END{if(skip||policy!=1)exit 1}' | digest) && [[ "$rest" = "$running" ]] && waft_ready
}
waft_mode(){
 tmsh -q list asm policy /Common/qa_guard blocking-mode 2>/dev/null | awk '
  NR==1 && NF==4 && $1=="asm" && $2=="policy" &&
    ($3=="qa_guard" || $3=="Common/qa_guard" || $3=="/Common/qa_guard") && $4=="{" {next}
  NR==2 && NF==2 && $1=="blocking-mode" && ($2=="enabled" || $2=="disabled") {mode=$2;next}
  NR==3 && NF==1 && $1=="}" {next}
  {bad=1;exit 1}
  END {if(bad || NR!=3 || !mode)exit 1;print mode}'
}
waft_preflight() (
 local file response
 file=$(mktemp /var/tmp/studio-guard.XXXXXXXX) || exit 1
 trap 'rm -f -- "$file" && [[ ! -e $file && ! -L $file ]] || exit 1' EXIT
 trap 'exit 1' HUP INT TERM
 printf '%s' "$payload" | base64 -d >"$file" &&
  [[ -f $file && ! -L $file && "$(stat -c %u:%a:%h "$file")" = "$EUID:600:1" &&
     "$(digest <"$file")" = "$declaration" ]] && waft_absent || exit 1
 response=$(tmsh -q load sys config verify merge file "$file" 2>&1) || exit 1
 [[ ! "${response,,}" =~ warning|error|invalid:|denied|fail: ]] && waft_absent
)

graph_owned(){
 local rest
 [[ $expected = "$changed" && $changed != "$parent_snapshot" && $changed != "$original" &&
    $changed == '17.5.1.6 0.0.25 nominal Standalone '* && ${changed##* } = "${original##* }" ]] || return 1
 rest=$(tmsh -q -c 'cd /; list recursive' | awk '
 BEGIN{
  required["asm policy Common/qa_guard"]=1
  required["ltm virtual Common/qa_service"]=1
  required["ltm policy Common/qa_enforce"]=1
  required["ltm pool Common/qa_pool"]=1
  required["ltm profile server-ssl Common/qa_guard_tls"]=1
  required["ltm node Common/qa_a"]=1
  required["ltm node Common/qa_b"]=1
  required["ltm virtual-address Common/198.51.100.91"]=0
  required["security bot-defense asm-profile Common/ASM_qa_guard"]=0
 }
 skip {if($0=="}")skip=0;else if($0!~/^[[:space:]]/)exit 1;next}
 /^[^[:space:]}]/{
  key=$0;sub(/ \{( \})?$/,"",key);sub(/ \/Common\//," Common/",key)
  if(key in required){
   if(++seen[key]!=1)exit 1
   skip=($0 !~ / \{ \}$/)
   next
  }
 }
 /Common\/(Drafts\/)?qa_|ASM_qa_|^asm policy /{exit 1}
 {print}
 END{if(skip)exit 1;for(key in required)if(required[key] && seen[key]!=1)exit 1}' | digest) &&
  [[ $rest = "$running" ]] && waft_ready
}
graph_parent(){
 local changed=$parent_snapshot
 [[ $expected = "$parent_snapshot" ]] && waft_owned
}
graph_policy(){
 local observed
 [[ $(waft_mode) = disabled ]] && observed=$(check_export disabled) &&
  [[ $observed =~ ^[a-f0-9]{64}$ && $(waft_mode) = disabled ]] || return 1
 if [[ -z $identity && $pending = parent ]];then identity=$observed;fi
 [[ $identity = "$observed" ]]
}
graph_check(){
 graph_owned && graph_policy && service_projection >/dev/null && graph_owned
}
graph_inverse(){
 local validation
 graph_check && validation=$(interactive_check "${remove_service[@]}") &&
  [[ $validation = CLEAN ]] && graph_owned
}
parent_inverse(){
 local validation
 graph_parent && graph_policy && graph_parent &&
  validation=$(interactive_check "$remove") && [[ $validation = CLEAN ]] && graph_parent
}
graph_settle(){
 local prior poll next
 sleep 19 && prior=$(snapshot) || return 1
 for poll in 1 2 3 4 5;do
  sleep 2 && next=$(snapshot) || return 1
  if [[ $next = "$prior" ]];then
   expected=$next
   if [[ $pending = sent_parent ]];then
    parent_snapshot=$next
    read -r parent_root ignored <<< "${parent_snapshot#*Standalone }"
    graph_parent || return 1
    pending=parent
   elif [[ $pending = sent_service ]];then
    if [[ $next = "$parent_snapshot" ]];then
     graph_parent || return 1
     pending=parent
     return 1
    fi
    changed=$next
    graph_owned || return 1
    pending=service
   else return 1;fi
   return 0
  fi
  prior=$next
 done
 return 1
}
graph_file(){
 [[ -f $file && ! -L $file && "$(stat -c %u:%a:%h "$file")" = "$EUID:600:1" &&
    "$(digest <"$file")" = "$service_hash" ]]
}
graph_remove_file(){
 [[ -z $file ]] || { rm -f -- "$file" && [[ ! -e $file && ! -L $file ]] && file=''; }
}
graph_restore(){
 local batch='' cmd response
 if [[ $pending = service ]];then
  graph_inverse || return 1
  for cmd in "${remove_service[@]}";do batch+="$cmd; ";done
  pending=uncertain
  response=$(tmsh -q -c "$batch" 2>&1) && [[ ! "${response,,}" =~ warning|error|invalid:|denied|fail: ]] || return 1
  expected=$parent_snapshot
  sleep 3 && graph_parent && sleep 2 && graph_parent || return 1
  pending=parent
 fi
 [[ $pending = parent ]] && parent_inverse || return 1
 pending=uncertain
 response=$(tmsh -q delete asm policy /Common/qa_guard 2>&1) &&
  [[ ! "${response,,}" =~ warning|error|invalid:|denied|fail: ]] || return 1
 expected=$original
 sleep 3 || return 1
 if ! waft_absent;then sleep 3 && waft_absent || return 1;fi
 sleep 2 && waft_absent || return 1
 pending=no
}
graph_finish(){
 local status=$?
 trap - EXIT
 trap '' HUP INT TERM
 graph_remove_file || status=96
 if [[ $pending = sent_parent || $pending = sent_service ]];then graph_settle || status=97;fi
 if [[ $pending = service || $pending = parent ]];then graph_restore || status=98;fi
 [[ $pending = no ]] || status=99
 exit "$status"
}
read_verb(){ IFS= read -r -u 3 -t 110 verb; }
emit_state(){ printf 'STUDIO107 wafgraph asm,ltm %s COMPLETE\n' "$1" | base64 -w0 && echo; }
pending=no
file=''
trap graph_finish EXIT
trap 'exit 96' HUP INT TERM
if [[ $action = inspect ]];then
 original=$first
 saved=$(waft_saved) || exit 71
else
 [[ $boot = "$approved_boot" ]] || exit 71
fi
expected=$first
read -r running peers <<< "${original#*Standalone }"
[[ $running =~ ^[0-9a-f]{64}$ && $saved =~ ^[0-9a-f]{64}$ ]] || exit 72
state=ABSENT
if [[ $action = rollback ]];then
 parent_snapshot="17.5.1.6 0.0.25 nominal Standalone $parent_root $peers"
 [[ $first = "$changed" && $parent_root != "$running" ]] && graph_inverse || exit 73
 state="ATTACHED $parent_root $identity"
else
 identity=''
 waft_absent || exit 74
fi
echo "INFO $boot $saved"
emit_state "$state" || exit 75
if [[ $action = inspect ]];then waft_absent && echo CLOSED; exit;fi
if [[ $action != rollback ]];then waft_preflight || { echo FORWARD; exit 76; };fi
guard_submission || exit 77
echo READY
read_verb && guard_submission || exit 78
if [[ $action = review ]];then
 [[ $verb = CLOSE ]] && waft_absent && echo CLOSED
 exit
fi
if [[ $action = deploy ]];then
 [[ $verb = APPLY ]] && waft_absent || exit 79
 pending=sent_parent
 response=$(tmsh -q -c "$create" 2>&1) || exit 80
 graph_settle && parent_inverse && [[ ! "${response,,}" =~ warning|error|invalid:|denied|fail: ]] || exit 81
 file=$(mktemp /var/tmp/studio-guard.XXXXXXXX) || exit 82
 printf '%s' "$service_payload" | base64 -d >"$file" && graph_file && graph_parent || exit 82
 response=$(tmsh -q load sys config verify merge file "$file" 2>&1) &&
  [[ ! "${response,,}" =~ warning|error|invalid:|denied|fail: ]] && graph_parent && graph_file || exit 83
 echo ATTACH_READY
 read_verb && [[ $verb = ATTACH ]] && graph_parent && graph_file || exit 84
 pending=sent_service
 response=$(tmsh -q load sys config merge file "$file" 2>&1) || exit 85
 graph_remove_file && graph_settle && [[ $pending = service && ! "${response,,}" =~ warning|error|invalid:|denied|fail: ]] || exit 86
 graph_check || exit 87
 echo "APPLIED $changed"
 emit_state "ATTACHED $parent_root $identity" || exit 88
 graph_inverse || { echo POST_INVERSE; exit 89; }
 echo REVERSIBLE
 read_verb && guard_submission || exit 90
 if [[ $verb = RETAIN ]];then
  graph_check || exit 91
  pending=no
  echo RETAINED
  exit 0
 fi
fi
[[ $verb = RESTORE && ( $action = rollback || $pending = service ) ]] || exit 92
pending=service
graph_restore || exit 93
echo DETACHED
read_verb && [[ $verb = CONFIRM ]] && waft_absent || exit 94
echo RESTORED
