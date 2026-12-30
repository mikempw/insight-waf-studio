// The attended supervisor checks the PTY for REBOOT REQUIRED before issuing
// this FPS-only permit. Readiness flags alone never establish that condition.
// A separate permit binds the measured running configuration to the
// disposable disk, immediately preceding provisioning receipt and boot.
// No caller-provided paths, object data, original disks or customer targets.
import {readFileSync} from 'node:fs';
import {isDeepStrictEqual as same} from 'node:util';
import {sha} from '../lib/rc88-saved-config.mjs';
import {fraudTarget} from './module106-grant.mjs';
import {fraudFixture} from './module106-provision.mjs';
import {validateTrialGrant} from '../lib/rc91-studio-policy.mjs';
const check=ok=>{if(!ok)throw Error('FRAUD_PERSIST_SCOPE')};
const hex=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);

export function saveProgram(ref){
 const {boot,running,saved,modules}=ref;
 check(arguments.length===1&&ref.disposableCopy===true&&[boot,running,saved].every(hex)&&
  ['asm,ltm','apm,ltm','fps,ltm'].includes(modules));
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
 local id sync active now
 id=$(sha256sum /proc/sys/kernel/random/boot_id |cut -c1-64) || exit 1
 [[ "$id" = '${boot}' ]]
 sync=$(tmsh -q show cm sync-status|awk '$1=="Status"||$1=="Status:"{print $2}') || exit 1
 [[ "$sync" = Standalone ]]
 tmsh -q show sys failover | grep 'Failover active' >/dev/null
 tmsh -q show sys mcp-state | grep -w full-config-load-succeed >/dev/null
 tmsh -q show sys ready | awk '$1~/^(config|license|provision)$/ && $2=="yes"{s[$1]++}END{exit !(s["config"]==1&&s["license"]==1&&s["provision"]==1)}'
 active=$(tmsh -q list sys provision level |awk '$1=="sys"{m=$3} $1=="level"&&$2!="none"{if($2!="nominal")exit 1;print m}'|sort|paste -sd,) || exit 1
 [[ "$active" = '${modules}' ]]
 now=$(tmsh -q -c 'cd /; list recursive' | digest) || exit 1
 [[ "$now" = '${running}' ]]
}
check_state
before=$(files) || exit 1
[[ "$before" = '${saved}' ]]
tmsh -q save sys config </dev/null >/dev/null
check_state
after=$(files) || exit 1
[[ "$after" =~ ^[0-9a-f]{64}$ && "$after" != "$before" ]]
check_state
again=$(files) || exit 1
[[ "$after" = "$again" ]]
echo SAVED`;
}
export function saveScope(side,ref,prior){
 check(arguments.length===3&&['1','2'].includes(side)&&hex(prior)&&ref.name==='F5BIGIP'+side);
 return sha(JSON.stringify(['107/save-fraud-copy',side,ref,prior,sha(saveProgram(ref))]));
}
export function saveTarget(grant,side,raw,closed,receipt){
 const prior=JSON.parse(raw);
 check(arguments.length===5&&Buffer.isBuffer(raw)&&Buffer.isBuffer(closed)&&raw.equals(closed)&&
  raw.equals(Buffer.from(JSON.stringify(prior)))&&grant.fraudIssued===prior.issued&&grant.fraudRequest===sha(raw));
 const {moduleTrial:ref}=grant;
 const undo=ref.modules!=='fps,ltm';
 const step=undo?'fraud-restore':'fraud-provision';
 validateTrialGrant('workflow94',prior,grant.binding,receipt.at);
 const from=fraudTarget(prior,side,step,fraudFixture(prior.moduleTrial,step));
 check(same(grant.references,prior.references)&&grant.issued>receipt.at&&grant.issued-receipt.at<2700000&&
  !['moduleWorker','platformTrial','cleanup'].some(k=>Object.hasOwn(grant,k))&&
  grant.wizardFixture===saveScope(side,ref,grant.fraudRequest));
 check(ref.modules===(undo?prior.references[Number(side)-1].modules:'fps,ltm')&&
  ref.running!==from.running&&same(ref,{...from,running:ref.running,modules:ref.modules}));
 const digest=(a,b)=>sha('modify sys provision '+a.modules.split(',')[0]+' level none\nmodify sys provision '+b.modules.split(',')[0]+' level nominal');
 check(Number.isSafeInteger(receipt.at)&&same(receipt.value,{
  result:'REQUESTED',version:'17.5.1.6',build:'0.0.25',prior:from.modules,requested:ref.modules,
  forward:digest(from,ref),inverse:digest(ref,from),validatedAndDiscarded:3,
  provisioningVerified:false,rollbackVerified:false,productionApproved:false,deploymentEnabled:false
 }));
 return ref;
}
export function priorFraudRequest(grant,side,root){
 const id=grant.fraudRequest,issued=grant.fraudIssued;
 check(hex(id)&&['1','2'].includes(side)&&Number.isSafeInteger(issued)&&issued>0);
 const file='/etc/insight-studio/workflow94.'+issued+'.closed';
 const bytes=readFileSync(file);
 const step=grant.moduleTrial.modules==='fps,ltm'?'fraud-provision':'fraud-restore';
 check(JSON.parse(bytes).issued===issued&&sha(bytes)===id);
 return saveTarget(grant,side,bytes,readFileSync(file),
  JSON.parse(readFileSync(root+'/trial-'+id+'-'+step+side+'-result.json')));
}
