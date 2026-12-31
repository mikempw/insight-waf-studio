// Read-only components for an isolated copy. RC46 checked the declaration
// header after merge. It did not pin the generated properties or any folder.
// A different representation must stop the lifecycle pending new evidence.
import {vectors} from './module106-survey.mjs';
import {trialProfile} from './profile107.mjs';

const check=ok=>{if(!ok)throw Error('DETACHED_INVENTORY_UNCONFIRMED')};
const hex=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s);
import {detachedInventory,quote,projector,fixture,dosExact} from '../lib/detached107-inventory.mjs';
export {detachedInventory};

// Separate from every lifecycle guard. Never treat a diagnostic as
// authorization, even when the target and all other bytes match.
// The historical app diagnostic checks the original flat path. It reports
// nested paths as related objects and cannot approve the measured pair.
export function detachedDiagnosticProgram(ref,family){
 check(arguments.length===2&&ref?.disposableCopy===true&&ref.modules===trialProfile&&
  ['F5BIGIP1','F5BIGIP2'].includes(ref.name)&&[ref.boot,ref.running,ref.saved,ref.point,ref.target,ref.config].every(hex));
 const f=fixture(family);
 return [
  'set +x','exec 2>/dev/null','set -eo pipefail','ulimit -c 0','unset LC_ALL',
  'same_copy(){',
  ' local boot saved',
  ' boot=$(sha256sum /proc/sys/kernel/random/boot_id | cut -c1-64) &&',
  ' saved=$(sha256sum /config/bigip.conf /config/bigip_base.conf | sha256sum | cut -c1-64) &&',
  ' [[ "$boot" = '+ref.boot+' && "$saved" = '+ref.saved+' ]]',
  '}',
  'same_copy || exit 71',
  "result=$(timeout -k 1 30 tmsh -q -c 'cd /; list recursive' </dev/null 2>&1 | /usr/bin/python -E -S -B -c "+quote(projector(f))+" diagnose "+ref.running+') || exit 72',
  'same_copy || exit 73',
  'printf "DETACHED107 '+family+' %s\\n" "$result"'
 ].join('\n');
}
export function parseDetachedDiagnostic(family,line){
 check(arguments.length===2&&typeof line==='string'&&line.length<=256&&/^[a-zA-Z0-9 -]+$/.test(line));
 const {body,fields:allowed}=fixture(family);
 const [tag,id,...parts]=line.split(' ');
 check(tag==='DETACHED107'&&id===family&&parts.length>=7&&parts.slice(0,7).every(x=>x==='0'||x==='1'));
 const [present,fieldMatches,exact,folder,nested,related,remainderMatches]=parts.slice(0,7).map(x=>x==='1');
 const fields=parts.slice(7);
 let last=-1;
 for(const name of fields){
  const index=allowed.indexOf(name);
  check(index>last);
  last=index;
 }
 const expected=family==='dos'?dosExact:['template'];
 check((present||!fields.length)&&(!fieldMatches||fields.includes(body.split(' ')[0]))&&
  (!exact||fieldMatches&&fields.join(' ')===expected.join(' '))&&(!(folder||nested)||related));
 return {present,fieldMatches,exact,folder,nested,related,remainderMatches,fields};
}
