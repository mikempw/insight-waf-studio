# New detached policy only. No untrusted file paths, overwrite, publish,
# direct signature modification, attached service or generated profile deletion.
exec 3<&0 </dev/null
unset LC_ALL
[[ $mode = PTY && $first == '17.5.1.6 0.0.25 nominal Standalone '* ]] || exit 70
[[ $declaration = e4d336eef243a5eed8b23736c1d746a11c6f67caec7e73dd99495c3a0221fb55 &&
   $remove = 'delete asm policy /Common/qa_guard' ]] || exit 70
same(){ local now; now=$(snapshot) && [[ "$now" = "$1" ]]; }
wafsig_saved(){ sha256sum /config/bigip.conf /config/bigip_base.conf | digest; }
wafsig_ready(){
 local files empty
 files=$(wafsig_saved) && [[ "$files" = "$saved" ]] &&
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
wafsig_absent(){
 local policies
 [[ $expected = "$original" ]] &&
  policies=$(tmsh -q list asm policy) && [[ -z $policies ]] &&
  tmsh -q -c 'cd /; list recursive' | awk '/Common\/(Drafts\/)?qa_|ASM_qa_|^asm policy /{exit 1}{print}' |
   digest | grep -Fx "$running" >/dev/null && wafsig_ready
}
# Remove only one policy and the optional same-name generated profile
# from the comparison. Full raw bytes of both remain in the postimage.
wafsig_owned(){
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
  END{if(skip||policy!=1)exit 1}' | digest) && [[ "$rest" = "$running" ]] && wafsig_ready
}
wafsig_mode(){
 tmsh -q list asm policy /Common/qa_guard blocking-mode 2>/dev/null | awk '
  NR==1 && NF==4 && $1=="asm" && $2=="policy" &&
    ($3=="qa_guard" || $3=="Common/qa_guard" || $3=="/Common/qa_guard") && $4=="{" {next}
  NR==2 && NF==2 && $1=="blocking-mode" && ($2=="enabled" || $2=="disabled") {mode=$2;next}
  NR==3 && NF==1 && $1=="}" {next}
  {bad=1;exit 1}
  END {if(bad || NR!=3 || !mode)exit 1;print mode}'
}
wafsig_effective(){
 local before after document stamp
 wafsig_owned && before=$(wafsig_mode) && [[ $before = enabled ]] &&
  document=$(check_export enabled) && [[ $document =~ ^[a-f0-9]{64}$ ]] &&
  sig_inventory after >/dev/null && [[ $policy_key =~ ^[a-f0-9]{64}$ ]] &&
  after=$(wafsig_mode) && [[ $before = "$after" ]] && wafsig_owned || return 1
 stamp=$(printf '%s %s %s' "$required_revision" "$policy_key" "$document" | digest) || return 1
 [[ $stamp =~ ^[a-f0-9]{64}$ && ( -z $identity || $identity = "$stamp" ) ]] || return 1
 identity=$stamp
}
fixed_file(){
 [[ -f $tmp && ! -L $tmp && "$(stat -c %u:%a:%h "$tmp")" = "$EUID:600:1" &&
    "$(digest <"$tmp")" = "$declaration" ]]
}
wafsig_inverse(){
 local validation
 wafsig_owned && validation=$(interactive_check "$remove") && [[ $validation = CLEAN ]] && wafsig_owned
}
wafsig_delete(){
 # Clear pending before the only delete attempt. No retries on uncertainty.
 pending=no
 wafsig_inverse || return 1
 tmsh -q delete asm policy /Common/qa_guard >/dev/null 2>&1 || return 1
 expected=$original
 sleep 3 || return 1
 if ! wafsig_absent;then sleep 3 && wafsig_absent || return 1;fi
 sleep 2 && wafsig_absent
}
wafsig_restore(){
 wafsig_effective && wafsig_delete
}
wafsig_settle(){
 local prior poll
 sleep 19 && prior=$(snapshot) || return 1
 for poll in 1 2 3 4 5;do
  sleep 2 && changed=$(snapshot) || return 1
  if [[ "$changed" = "$prior" ]];then
   expected=$changed
   wafsig_owned || return 1
   pending=owned
   return 0
  fi
  prior=$changed
 done
 return 1
}
wafsig_finish(){
 local status=$?
 trap - EXIT
 trap '' HUP INT TERM
 if [[ $pending = sent ]];then wafsig_settle || status=97;fi
 # Failure before the first valid export may still be a partial import.
 # Only a stable owned delta on the isolated system can be reversed.
 if [[ $pending = owned ]];then wafsig_delete || status=97;fi
 if [[ $pending = yes ]];then wafsig_restore || status=97;fi
 if [[ -n $tmp ]];then
  rm -f -- "$tmp" && [[ ! -e $tmp && ! -L $tmp ]] || status=99
 fi
 exit "$status"
}
read_verb(){ IFS= read -r -u 3 -t 110 verb; }
pending=no
tmp=
if [[ $action = inspect ]];then required_revision=;fi
if [[ $action != rollback ]];then identity=;fi
trap wafsig_finish EXIT
trap 'exit 96' HUP INT TERM
if [[ $action = inspect ]];then
 original=$first
 saved=$(wafsig_saved) || exit 71
else
 [[ $boot = "$approved_boot" ]] || exit 71
fi
expected=$first
read -r running peers <<< "${original#*Standalone }"
[[ $running =~ ^[0-9a-f]{64}$ && $saved =~ ^[0-9a-f]{64}$ ]] || exit 72
sig_help >/dev/null && sig_inventory before >/dev/null || exit 73
if [[ $action = rollback ]];then
 [[ $first = "$changed" ]] && wafsig_effective && wafsig_inverse || exit 73
 state="IMPORTED $required_revision $identity"
else
 wafsig_absent || exit 74
 state="ABSENT $catalog_revision"
fi
echo "INFO $boot $saved"
printf 'STUDIO107 wafsig asm,ltm %s COMPLETE\n' "$state" | base64 -w0 || exit 75
echo
if [[ $action = inspect ]];then wafsig_absent && echo CLOSED; exit;fi
if [[ $action != rollback ]];then
 tmp=$(mktemp /var/tmp/studio-guard.XXXXXXXX.json) || exit 76
 printf '%s' "$payload" | base64 -d >"$tmp" && fixed_file && wafsig_absent || exit 76
fi
guard_submission || exit 77
echo READY
read_verb && guard_submission || exit 78
if [[ $action = review ]];then
 [[ $verb = CLOSE ]] && sig_inventory before >/dev/null && wafsig_absent && echo CLOSED
 exit
fi
if [[ $action = deploy ]];then
 [[ $verb = APPLY ]] && sig_inventory before >/dev/null && wafsig_absent && fixed_file || exit 79
 pending=sent
 response=$(tmsh -q load asm policy /Common/qa_guard file "$tmp" 2>&1) || exit 80
 pending=settling
 wafsig_settle && wafsig_effective || exit 81
 pending=yes
 [[ ! "${response,,}" =~ warning|error|invalid:|denied|fail: ]] || exit 82
 rm -f -- "$tmp" && [[ ! -e $tmp && ! -L $tmp ]] || exit 82
 tmp=
 echo "APPLIED $changed"
 printf 'STUDIO107 wafsig asm,ltm IMPORTED %s %s COMPLETE\n' "$required_revision" "$identity" | base64 -w0 || exit 83
 echo
 wafsig_inverse || { echo POST_INVERSE; exit 84; }
 echo REVERSIBLE
 read_verb && guard_submission || exit 85
 if [[ $verb = RETAIN ]];then
  wafsig_effective || exit 86
  pending=no
  echo RETAINED
  exit 0
 fi
fi
[[ $verb = RESTORE && ( $action = rollback || $pending = yes ) ]] && wafsig_restore || exit 87
echo DETACHED
read_verb && [[ $verb = CONFIRM ]] && wafsig_absent || exit 88
echo RESTORED
