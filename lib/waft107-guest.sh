# One fixed standalone TMOS 17.5.1.6 policy. Direct creation only.
# Even a discarded PTY create can leave an ASM-generated BOT profile.
# Never save system configuration, delete a BOT profile, or re-publish.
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
  empty=$(tmsh -q -c 'cd /; list net vlan recursive; list net self recursive; list ltm node recursive; list ltm pool recursive; list ltm virtual recursive; list ltm virtual-address recursive') &&
  [[ -z $empty ]] && guard_submission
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
waft_effective(){
 local before after
 waft_owned && before=$(waft_mode) && check_export "$before" >/dev/null 2>&1 &&
  after=$(waft_mode) && [[ $before = "$after" ]] && waft_owned || return 1
 observed=$before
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
waft_inverse(){
 local validation
 waft_owned && validation=$(interactive_check "$remove") && [[ $validation = CLEAN ]] && waft_owned
}
waft_delete(){
 # Clear pending before the only delete attempt. No retries on uncertainty.
 pending=no
 waft_inverse || return 1
 tmsh -q delete asm policy /Common/qa_guard >/dev/null 2>&1 || return 1
 expected=$original
 sleep 3 || return 1
 if ! waft_absent;then sleep 3 && waft_absent || return 1;fi
 sleep 2 && waft_absent
}
waft_restore(){
 waft_effective && [[ $observed = "$held_mode" ]] && waft_delete
}
waft_settle(){
 local prior poll
 sleep 19 && prior=$(snapshot) || return 1
 for poll in 1 2 3 4 5;do
  sleep 2 && changed=$(snapshot) || return 1
  if [[ "$changed" = "$prior" ]];then
   expected=$changed
   waft_owned || return 1
   pending=owned
   return 0
  fi
  prior=$changed
 done
 return 1
}
waft_finish(){
 local status=$?
 trap - EXIT
 trap '' HUP INT TERM
 # Lost create replies and bad exports never prove retention. As in the
 # paired trial, remove only the exact isolated, stable and owned change.
 # Failed ownership checks, drift or an uncertain delete stop here.
 if [[ $pending = sent ]];then waft_settle || status=97;fi
 if [[ $pending = owned || $pending = yes ]];then waft_delete || status=97;fi
 exit "$status"
}
read_verb(){ IFS= read -r -u 3 -t 110 verb; }
pending=no
trap waft_finish EXIT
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
 [[ $first = "$changed" ]] && waft_effective && [[ $observed = disabled ]] && waft_inverse || exit 73
 held_mode=disabled
 state=TRANSPARENT
else
 waft_absent || exit 74
fi
echo "INFO $boot $saved"
printf 'STUDIO107 waft asm,ltm %s COMPLETE\n' "$state" | base64 -w0 || exit 75
echo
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
 pending=sent
 response=$(tmsh -q -c "$create" 2>&1) || exit 80
 pending=settling
 waft_settle && waft_effective || exit 81
 held_mode=$observed
 pending=yes
 [[ $observed = disabled && ! "${response,,}" =~ warning|error|invalid:|denied|fail: ]] || exit 82
 echo "APPLIED $changed"
 printf 'STUDIO107 waft asm,ltm TRANSPARENT COMPLETE\n' | base64 -w0 || exit 83
 echo
 waft_inverse || { echo POST_INVERSE; exit 84; }
 echo REVERSIBLE
 read_verb && guard_submission || exit 85
 if [[ $verb = RETAIN ]];then
  waft_effective && [[ $observed = disabled ]] || exit 86
  pending=no
  echo RETAINED
  exit 0
 fi
fi
[[ $verb = RESTORE && ( $action = rollback || $pending = yes ) ]] && waft_restore || exit 87
echo DETACHED
read_verb && [[ $verb = CONFIRM ]] && waft_absent || exit 88
echo RESTORED
