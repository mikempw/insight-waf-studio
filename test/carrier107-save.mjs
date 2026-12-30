// A separate permit binds the measured running configuration to the
// disposable disk, immediately preceding provisioning receipt and boot.
// No caller-provided paths, object data, original disks or customer targets.
import {readFileSync} from 'node:fs';
import {isDeepStrictEqual as same} from 'node:util';
import {sha} from '../lib/rc88-saved-config.mjs';
import {carrierTarget} from './module106-grant.mjs';
import {carrierFixture} from './module106-provision.mjs';
import {validateTrialGrant} from '../lib/rc91-studio-policy.mjs';
const check=ok=>{if(!ok)throw Error('CARRIER_PERSIST_SCOPE')};
const hex=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);

export function saveProgram(ref){
 const {boot,running,saved,modules}=ref;
 check(arguments.length===1&&ref.disposableCopy===true&&[boot,running,saved].every(hex)&&
  ['asm,ltm','apm,ltm','cgnat,ltm'].includes(modules));
 return `set -euo pipefail
exec </dev/null
unset LC_ALL
umask 077
lock=/var/run/insight-studio-priority94
mkdir -m700 "$lock"
exec 8< "$lock"
trap '[[ "$lock" -ef /proc/$$/fd/8 ]] && rmdir "$lock"' EXIT
flock -n 8
digest(){ sha256sum|cut -c1-64; }
files(){ sha256sum /config/bigip.conf /config/bigip_base.conf | digest; }
check_state(){
 [[ "$lock" -ef /proc/$$/fd/8 && ! -L "$lock" ]]
 [[ "$(sha256sum /proc/sys/kernel/random/boot_id |cut -c1-64)" = '${boot}' ]]
 [[ "$(tmsh -q show cm sync-status|awk '$1=="Status"||$1=="Status:"{print $2}')" = Standalone ]]
 tmsh -q show sys failover | grep 'Failover active' >/dev/null
 tmsh -q show sys mcp-state | grep -w full-config-load-succeed >/dev/null
 tmsh -q show sys ready | awk '$1~/^(config|license|provision)$/ && $2=="yes"{s[$1]++}END{exit !(s["config"]==1&&s["license"]==1&&s["provision"]==1)}'
 [[ "$(tmsh -q list sys provision level |awk '$1=="sys"{m=$3} $1=="level"&&$2!="none"{if($2!="nominal")exit 1;print m}'|sort|paste -sd,)" = '${modules}' ]]
 [[ "$(tmsh -q -c 'cd /; list recursive' | digest)" = '${running}' ]]
}
check_state
[[ "$(files)" = '${saved}' ]]
tmsh -q save sys config </dev/null >/dev/null
check_state
test "$(files)" != '${saved}'
echo SAVED`;
}
export function saveScope(side,ref,prior){
 check(arguments.length===3&&['1','2'].includes(side)&&hex(prior)&&ref.name==='F5BIGIP'+side);
 return sha(JSON.stringify(['107/save-carrier-copy',side,ref,prior,sha(saveProgram(ref))]));
}
export function saveTarget(grant,side,raw,closed,receipt){
 const prior=JSON.parse(raw);
 check(arguments.length===5&&Buffer.isBuffer(raw)&&Buffer.isBuffer(closed)&&raw.equals(closed)&&
  raw.equals(Buffer.from(JSON.stringify(prior)))&&grant.carrierRequest===sha(raw));
 const {moduleTrial:ref}=grant;
 const undo=ref.modules!=='cgnat,ltm';
 const step=undo?'carrier-restore':'carrier-provision';
 validateTrialGrant('workflow94',prior,grant.binding,receipt.at);
 const from=carrierTarget(prior,side,step,carrierFixture(prior.moduleTrial,step));
 check(same(grant.references,prior.references)&&grant.issued>receipt.at&&grant.issued-receipt.at<2700000&&
  !['moduleWorker','platformTrial','cleanup'].some(k=>Object.hasOwn(grant,k))&&
  grant.wizardFixture===saveScope(side,ref,grant.carrierRequest));
 check(ref.modules===(undo?prior.references[Number(side)-1].modules:'cgnat,ltm')&&
  ref.running!==from.running&&same(ref,{...from,running:ref.running,modules:ref.modules}));
 const r=receipt.value;
 check(Number.isSafeInteger(receipt.at)&&r.result==='REQUESTED'&&r.prior===from.modules&&r.requested===ref.modules&&
  r.productionApproved===false&&r.deploymentEnabled===false&&r.validatedAndDiscarded===3);
 return ref;
}
export function priorCarrierRequest(grant,side,root){
 const id=grant.carrierRequest,issued=grant.carrierIssued;
 check(hex(id)&&['1','2'].includes(side)&&Number.isSafeInteger(issued)&&issued>0);
 const file='/etc/insight-studio/workflow94.'+issued+'.closed';
 const bytes=readFileSync(file);
 const step=grant.moduleTrial.modules==='cgnat,ltm'?'carrier-provision':'carrier-restore';
 check(JSON.parse(bytes).issued===issued&&sha(bytes)===id);
 return saveTarget(grant,side,bytes,readFileSync(file),
  JSON.parse(readFileSync(root+'/trial-'+id+'-'+step+side+'-result.json')));
}
