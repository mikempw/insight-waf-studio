// Fixed pair on a disposable copy only. RC.46 proved header presence
// after a merge, not generated defaults or an exact TMSH readback.
import {accessVectors} from './access107.mjs';
import {trialProfile} from './profile107.mjs';

const check=ok=>{if(!ok)throw Error('LINKED_INVENTORY_UNCONFIRMED')};
const hex=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
const policy='apm policy access-policy /Common/qa_access';
const profile='apm profile access /Common/qa_ap';
function fixture(){
 const rows=accessVectors().filter(([id])=>id==='access-pair');
 check(trialProfile==='apm,asm,ltm'&&JSON.stringify(rows)===JSON.stringify([['access-pair',
  ['create '+policy+' type access-policy','create '+profile+' access-policy /Common/qa_access log-settings add { /Common/default-log-setting }'],
  ['delete '+profile,'delete '+policy]]]));
}

// The scoped reads expose only the pair. The root listing additionally
// contains eleven generated APM objects. Hash those observed bytes on the
// guest in listing order, allowing only the shared creation timestamp to
// vary. The independent diagnostic still describes just the two inputs.
import {linkedInventory,quote,projector,fields} from '../lib/linked107-inventory.mjs';
export {linkedInventory};

// Standalone diagnostic only, never a preimage check or a permit.
export function linkedDiagnosticProgram(ref){
 check(arguments.length===1&&ref?.disposableCopy===true&&ref.modules===trialProfile&&
  ['F5BIGIP1','F5BIGIP2'].includes(ref.name)&&[ref.boot,ref.running,ref.saved,ref.point,ref.target,ref.config].every(hex));
 fixture();
 return [
  'set +x','exec 2>/dev/null','set -eo pipefail','ulimit -c 0','unset LC_ALL',
  'same_copy(){',
  ' local boot saved',
  ' boot=$(sha256sum /proc/sys/kernel/random/boot_id | cut -c1-64) &&',
  ' saved=$(sha256sum /config/bigip.conf /config/bigip_base.conf | sha256sum | cut -c1-64) &&',
  ' [[ "$boot" = '+ref.boot+' && "$saved" = '+ref.saved+' ]]',
  '}',
  'same_copy || exit 71',
  "result=$(timeout -k 1 30 tmsh -q -c 'cd /; list recursive' </dev/null 2>&1 | /usr/bin/python -E -S -B -c "+quote(projector)+" diagnose "+ref.running+') || exit 72',
  'same_copy || exit 73',
  'printf "LINKED107 %s\\n" "$result"'
 ].join('\n');
}

export function parseLinkedDiagnostic(line){
 check(arguments.length===1&&typeof line==='string'&&line.length<=1024&&/^[a-zA-Z0-9 ,-]+$/.test(line));
 const [tag,...parts]=line.split(' ');
 check(tag==='LINKED107'&&parts.length===11&&parts.slice(0,9).every(s=>s==='1'||s==='0'));
 const [policyPresent,profilePresent,typeMatches,bindingMatches,logMatches,exactPolicy,exactProfile,
  related,remainderMatches]=parts.slice(0,9).map(s=>s==='1');
 const [policyFields,profileFields]=parts.slice(9).map((s,i)=>{
  const names=s==='-'?[]:s.split(',');
  let last=-1;
  for(const name of names){
   const index=fields[i].indexOf(name);
   check(index>last);
   last=index;
  }
  return names;
 });
 check((policyPresent||!policyFields.length)&&(profilePresent||!profileFields.length)&&
  (!typeMatches||policyFields.includes('type'))&&(!bindingMatches||profileFields.includes('access-policy'))&&
  (!logMatches||profileFields.includes('log-settings'))&&(!exactPolicy||typeMatches&&policyFields.length===1)&&
  (!exactProfile||bindingMatches&&logMatches&&profileFields.length===2));
 return {policyPresent,profilePresent,typeMatches,bindingMatches,logMatches,exactPolicy,exactProfile,
  related,remainderMatches,policyFields,profileFields};
}
