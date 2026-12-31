// Isolate the fixture 44 merge path from the LTM service and the detached
// create. This is a diagnostic candidate only. No writer, grant or transport.
import {createHash} from 'node:crypto';
import {splitWaf107} from './waf107-split.mjs';

const digest=text=>createHash('sha256').update(text).digest('hex');
const proposal='00bb8c61a50011604299a3d3affe43244ab82af6f0ee0135b67772752986b1cf';
export function mode107Fixture(){
 const {version,build,modules,source,detached,requested}=splitWaf107();
 const {base,declaration:change,rollback}=detached;
 if(arguments.length||digest(change)!==proposal||rollback!=='delete asm policy /Common/qa_guard')
  throw Error('WAF_MODE_SCOPE');
 return Object.freeze({version,build,modules,source,proposal,mode:'merge',base,change,rollback,requested,
  status:'CANDIDATE_ONLY',liveTargetChecked:false,rollbackVerified:false,trafficVerified:false,
  productionApproved:false,deploymentEnabled:false});
}

// Intended for an isolated, fresh, attended ASM/LTM copy, after a stable
// post-merge snapshot and before the existing inverse and recovery checks.
// Use the existing guest's check_export to inspect and erase its local file.
// Never infer an alternative mode from a failed read or a failed export.
export function mode107Readback(){
 if(arguments.length)throw Error('WAF_MODE_SCOPE');
 return String.raw`
sample_mode107(){
 local actual
 actual=$(tmsh -q list asm policy /Common/qa_guard blocking-mode 2>/dev/null) || return 1
 awk '
  NR==1 && NF==4 && $1=="asm" && $2=="policy" &&
   ($3=="qa_guard" || $3=="Common/qa_guard" || $3=="/Common/qa_guard") && $4=="{" {next}
  NR==2 && NF==2 && $1=="blocking-mode" && ($2=="enabled" || $2=="disabled") {mode=$2;next}
  NR==3 && NF==1 && $1=="}" {next}
  {bad=1;exit 1}
  END {if(bad || NR!=3 || !mode)exit 1;print mode}' <<< "$actual"
}
inspect_mode107(){
 local before after
 [[ $# = 0 && $loaded = yes && $detached = yes && $stable = yes && $levels = asm,ltm &&
    $declaration = 00bb8c61a50011604299a3d3affe43244ab82af6f0ee0135b67772752986b1cf ]] || return 1
 guard_submission && unchanged_files && owned || return 1
 before=$(sample_mode107) || return 1
 check_export "$before" >/dev/null 2>&1 || return 1
 after=$(sample_mode107) && [[ "$after" = "$before" ]] || return 1
 guard_submission && unchanged_files && owned || return 1
 case "$before" in
  disabled) echo 'MODE disabled transparent';;
  enabled) echo 'MODE enabled blocking';;
  *) return 1;;
 esac
}
`;
}
