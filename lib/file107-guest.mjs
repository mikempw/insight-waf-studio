// Generate definitions only. The plan guest calls file107_preflight on
// review/deploy, then file107_apply only after the journaled APPLY verb.
// The caller provides paired_other with the matching namespace projection,
// the trusted receipt's missing-delete verdict, and normal rollback guards.
import {request107} from './request107-inventory.mjs';
import {link107} from './link107-inventory.mjs';
import {createHash} from 'node:crypto';
import {rule107} from './rule107-inventory.mjs';
import {fixedTemplate107} from './template107.mjs';
import {fps107} from './fps107-inventory.mjs';
import {cgnat107} from './cgnat107-inventory.mjs';

function choice(id,key,text,sha,first=key){
 if(createHash('sha256').update(text).digest('hex')!==sha||!text.startsWith(first+' {'))throw Error('FILE107_SCOPE');
 return `  ${id}) key='${key}'
   wanted=${sha}
   payload=${Buffer.from(text).toString('base64')} ;;`;
}
export function file107Guest(){
 if(arguments.length)throw Error('FILE107_SCOPE');
 return mergeGuest([
  choice('rule',rule107.key,rule107.merge,'4e2bc396dfc90045ed86dffa79e730b07dd5d401e735c05bb47b8d284bcaea24'),
  choice('template','sys application template /Common/qa_template',fixedTemplate107,'e02de29b6dd04d07b3aa7fa380fe8a18bd50667693e347744a86488d4fa14fd7')
 ].join('\n'));
}
// Both variants own the same object and inverse. Include only the selected
// declaration in this program so a change of family cannot select the other.
export function carrier107Guest(family){
 if(arguments.length!==1)throw Error('FILE107_SCOPE');
 const {key,merge}=cgnat107(family);
 return mergeGuest(choice(family,key,merge,family==='lsn'?
  '12d26192f62579e0593fd6c3ab78317c539f9c24cc9596b717b9047d4e80c380':
  'a9f66e186b80ab4eafa151a1d532b3e64f397e7a65bf5293a11a6e94f345d86a'));
}
export function fps107Guest(){
 if(arguments.length)throw Error('FILE107_SCOPE');
 return mergeGuest(choice('fps',fps107.key,fps107.merge,
  'c28b083a5e01a5dd647d7aeac7277c5db744139211e4187042e705e67556771a'));
}
export function link107Guest(){
 if(arguments.length)throw Error('FILE107_SCOPE');
 return mergeGuest(choice('link',link107.object,link107.create,
  '8559ad6f363ac5618fff3148945483a8dc7489b99c7795261851217bfe0222ca','gtm datacenter /Common/qa_dc'),2);
}
export function request107Guest(){
 if(arguments.length)throw Error('FILE107_SCOPE');
 return mergeGuest(choice('request',request107.object,request107.create,
  'cc6dccd158eee67f0b46c7f0a15f9aae91b0d7c19b24bc9dca8e352724e1a5e8',
  'apm policy agent ending-reject /Common/qa_request_reject_ag'),4);
}
function requestControls(){
 return `
   [[ \${#request_missing[@]} = 4 && "$file107_missing" = "\${request_missing[0]}" ]] || exit 1
   for control in 1 2 3;do
    [[ "\${request_missing[control]}" =~ ^REJECTED[[:space:]]01[[:xdigit:]]{6}:3$ ]] &&
     baseline107 && result=$(interactive_check "\${reverse[control]}") &&
     [[ "$result" = "\${request_missing[control]}" ]] || exit 1
   done
   missing_agent() (
    local file message code rc=0
    umask 077
    file=$(mktemp /var/tmp/studio.XXXXXXXX) || exit 1
    trap 'rm -f -- "$file"' EXIT
    trap 'exit 1' HUP INT TERM
    printf %s '@B64@' | base64 -d > "$file" || exit 1
    exact_missing(){ [[ -f "$file" && ! -L "$file" && "$(digest < "$file")" = 'dea4f4a565fcf51444897cce538dd70cc37d0bbf3af5207a2748aa68486dc1ad' ]]; }
    baseline107 && exact_missing || exit 1
    message=$(tmsh -q load sys config verify merge file "$file" 2>&1) || rc=$?
    exact_missing && [[ $rc == 1 && ! $message =~ [Ww][Aa][Rr][Nn][Ii][Nn][Gg] ]] || exit 1
    code=$(printf '%s\\n' "$message" | grep -Eo '[0-9a-fA-F]{8}:[0-9]{1,2}:') &&
     [[ $code = '01020036:3:' ]] &&
     printf '%s\\n' "$message" | grep -E '^01020036:3:[[:blank:]]*[^[:space:]]' >/dev/null || exit 1
    rm -f -- "$file" && [[ ! -e "$file" && ! -L "$file" ]] || exit 1
    trap - EXIT
   )
   missing_agent && baseline107 || exit 1`.replace('@B64@',Buffer.from(request107.missing).toString('base64'));
}
function mergeGuest(cases,count=1){
 const link=count===2,request=count===4;
 const extra=request?' "\${reverse[1]}" = "delete apm policy policy-item /Common/qa_request_start" &&'+
  ' "\${reverse[2]}" = "delete apm policy policy-item /Common/qa_request_reject" &&'+
  ' "\${reverse[3]}" = "delete apm policy agent ending-reject /Common/qa_request_reject_ag" &&':'';
 return `file107_ready=
file107_check() (
 set +x
 set -o pipefail
 local key wanted payload file message result
 [[ $# = 1 && $phase = original && "$first" = "$original" && "$expected" = "$original" &&
    "$original" == '17.5.1.6 0.0.25 nominal Standalone '* &&
    \${#forward[@]} = 1 && \${#reverse[@]} = ${count} ]] || exit 1
 case "$paired_kind" in
${cases}
  *) exit 1 ;;
 esac
 [[ "$object" = "$key" && "\${reverse[0]}" = "delete $key" &&${extra}${link?' "${reverse[1]}" = "delete gtm datacenter /Common/qa_dc" &&':''}
    "$(printf %s "\${forward[0]}" | digest)" = "$wanted" ]] || exit 1
 baseline107(){
  check_scoped_phase original && guard_submission
 }
 case "$1" in
  verify)
   [[ ( $action = review || $action = deploy ) &&
      "$file107_missing" =~ ^REJECTED[[:space:]]01[[:xdigit:]]{6}:3$ ]] &&
    baseline107 && result=$(interactive_check "\${reverse[0]}") &&
    [[ "$result" = "$file107_missing" ]] || exit 1${link?`
   [[ "$file107_missing_dc" =~ ^REJECTED[[:space:]]01[[:xdigit:]]{6}:3$ ]] &&
    baseline107 && result=$(interactive_check "\${reverse[1]}") &&
    [[ "$result" = "$file107_missing_dc" ]] && baseline107 || exit 1`:request?requestControls():''} ;;
  apply)
   [[ $action = deploy && $verb = APPLY && "$file107_ready" = "$wanted" ]] || exit 1 ;;
  *) exit 1 ;;
 esac
 umask 077
 file=$(mktemp /var/tmp/studio.XXXXXXXX) || exit 1
 trap 'rm -f -- "$file"' EXIT
 trap 'exit 1' HUP INT TERM
 printf %s "$payload" | base64 -d > "$file" || exit 1
 exact107(){
  [[ -f "$file" && ! -L "$file" && "$(digest < "$file")" = "$wanted" ]]
 }
 baseline107 && exact107 || exit 1
 message=$(tmsh -q load sys config verify merge file "$file" 2>&1) &&
  [[ $message =~ ^[[:space:]]*Validating[[:space:]]configuration[.][.][.][[:space:]]+"$file"[[:space:]]*$ ]] || exit 1
 exact107 && baseline107 && exact107 || exit 1
 if [[ $1 = apply ]];then
  message=$(tmsh -q load sys config merge file "$file" 2>&1) || exit 1
  [[ -z "$message" || $message =~ ^[[:space:]]*Loading[[:space:]]configuration[.][.][.][[:space:]]+"$file"[[:space:]]*$ ]] || exit 1
 fi
 rm -f -- "$file" && [[ ! -e "$file" && ! -L "$file" ]] || exit 1
 trap - EXIT
)
file107_preflight(){
 file107_ready=
 [[ $# = 0 ]] && file107_check verify || return 1
 if [[ $action = deploy ]]; then file107_ready=$(printf %s "\${forward[0]}" | digest) || return 1;fi
}
file107_apply(){
 local ready=$file107_ready
 file107_ready=
 [[ $# = 0 && -n "$ready" ]] && file107_ready="$ready" file107_check apply
}`;
}
