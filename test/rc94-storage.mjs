// Attended, fixed VE storage operation. No guest command or size parameter.
// The original snapshot and controller holds must survive the entire trial.
import {readFileSync,lstatSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {isIPv4} from 'node:net';
import {isDeepStrictEqual as same} from 'node:util';
import {checkStorageGrant} from '../lib/rc91-studio-policy.mjs';
import {sha,protectedFile,writePrivate,syncDir} from '../lib/rc88-saved-config.mjs';
import {pairedTransport} from './rc88-singletons.mjs';
import {storageReference,diagnosticFields} from './rc91-maintenance.mjs';
import {readVolume,parseVolume} from './rc93-appdata.mjs';
import {requireStable} from './rc91-local-admission.mjs';
import {maintenanceRequests,verifyProvisionReports} from './rc91-provision-check.mjs';
const check=x=>{if(!x)throw Error('Storage maintenance unconfirmed')};
const modes=['growcopy','groworiginal','checkcopy','checkoriginal'];
export function hostProof(id,copy){
 check(typeof copy==='boolean');
 check(Number.isSafeInteger(id)&&id>0);
 return 'id='+id+'\n'+`set -euo pipefail
export LC_ALL=C
test -z "$(qm pending "$id"|grep -E '^[+-]'||true)"
test "$(qm listsnapshot "$id" |wc -l)" -eq 4
parent=studio91return114
tmpdisk="vm-$id-disk-9494"
cfg=$(qm config "$id" --current)
echo "$cfg"|grep -Fxq "parent: $parent"
snap=$(qm config "$id" --snapshot "$parent")
disk=$(echo "$snap"|sed -n 's/^virtio0: //p')
src=$(echo "$disk"|cut -d, -f1)
pool=$(echo "$src"|cut -d: -f1)
path=$(pvesm path "$src")
[[ "$path" == /dev/zvol/* ]]
vol=\${path#/dev/zvol/}
[[ "$vol" == */vm-"$id"-disk-* ]]
ref="$vol@studio94appdata"
tmpvol="\${vol%/*}/$tmpdisk"
tmpid="$pool:$tmpdisk"
test "$(pvesm path "$tmpid")" = "/dev/zvol/$tmpvol"
test "$disk" = "$src,iothread=1,size=114G"
test "$(blockdev --getsize64 "$path")" = 122406567936
test "$(zfs get -Hpo value volsize "$vol@$parent")" = 122406567936

test "$(zfs get -Hpo value origin "$tmpvol")" = "$ref"
test "$(blockdev --getsize64 "/dev/zvol/$tmpvol")" = 122406567936
`+
 (copy?`echo "$cfg"|grep -Fxq "virtio0: $tmpid,iothread=1,size=114G"
echo "$cfg"|grep -Fxq "unused1: $src"
test "$(zfs get -Hpo value written@studio94appdata "$vol")" = 0
`:`echo "$cfg"|grep -Fxq "virtio0: $disk"
echo "$cfg"|grep -Fxq "unused1: $tmpid"
`)+`test "$(zfs get -Hpo value volsize "$ref")" = 122406567936
test "$(zfs list -H -r -t snapshot "$vol"|wc -l)" -eq 4
qm status "$id"|grep -qx 'status: running'
zfs get -Hpo value guid "$ref"
`;
}
function run(args,input){
 const socket=lstatSync(args[1]);
 check(socket.isSocket()&&socket.uid===process.getuid()&&(socket.mode&0o077)===0);
 const r=spawnSync('/usr/bin/ssh',[...args,'bash -s'],{input,encoding:'utf8',
  stdio:['pipe','pipe','ignore'],timeout:45000,maxBuffer:1024});
 if(r.error||r.status!==0)console.error('Storage check failed',r.status??'transport');
 check(!r.error&&r.status===0);
 return r.stdout;
}
export function scheduleScript(snapshot){
 check(/^17\.5\.1\.6 0\.0\.25 nominal Standalone(?: [a-f0-9]{64}){3}$/.test(snapshot));
 return readFileSync(new URL('../offline/src/probe.sh',import.meta.url),'utf8').replaceAll('\r\n','\n')+`
set -eo pipefail
test "$(snapshot </dev/null)" = '${snapshot}' || exit 71
test "$(blockdev --getsize64 /dev/vda)" = 122406567936 || exit 72
pending(){
 tmsh -q show sys disk directory </dev/null | awk -v expected="$1" '
  $1 ~ /^\\// {count++; if($1=="/appdata" && $2=="26128384" && $3==expected)hit++
    else if($3!="-")bad++}
  END {exit !(count==5 && hit==1 && !bad)}'
}
pending - || exit 73
tmsh -q modify sys disk directory /appdata new-size 33554432 </dev/null >/dev/null || exit 74
pending 33554432 || exit 75
echo SCHEDULED
`;
}
function boot(pair){
 const value=run(pairedTransport(...pair),'cat /proc/sys/kernel/random/boot_id\n');
 check(/^[0-9a-f-]{36}\n$/.test(value));
 return sha(value);
}
const audit=(root,phase)=>root+'/rc94-appdata-'+phase+'.json';
function record(root,phase,value){
 writePrivate(audit(root,phase),Buffer.from(JSON.stringify(value)));
 syncDir(root);
}
function load(root,phase){return JSON.parse(protectedFile(audit(root,phase),32768))}
export async function storagePair(inspect,root,key,socket,anchor,mode){
 check(modes.includes(mode));
 const copy=mode.endsWith('copy'),schedule=mode.startsWith('grow');
 const stage=copy?'copy':'original';
 const raw=readFileSync(root+'/rc57-incidents/expectations.json');
 check(sha(raw)===anchor);
 const {targets,controller}=JSON.parse(raw);
 check(targets[1].name==='F5BIGIP2'&&isIPv4(controller));
 const guard=()=>{
  const guid=run(['-S',socket,'-T','-F','/dev/null','-oBatchMode=yes','-oProxyCommand=false','--','root@'+controller],
   hostProof(targets[1].id,copy));
  check(/^[1-9][0-9]{0,19}\n$/.test(guid));
  return sha(guid);
 };
 const observe=()=>{
  const point=guard();
  const sample=inspect();
  console.error('Checking encrypted layout and key metadata');
  const ref=storageReference(sample,root,key,!schedule);
  const pair=sample.inputs[1];
  check(pair[1].host===targets[1].host&&pair[1].modules==='apm,ltm');
  const volume=readVolume(pair);
  check(volume.directoryKiB===(schedule?26128384:33554432)&&
    (schedule?volume.wholeMiB===25115:volume.wholeMiB>=28138));
  const identity=boot(pair);
  check(point===guard());
  return {sample,point,ref,volume,identity,pair};
 };
 const first=observe();
 const {point,identity,pair,volume}=first;
 const binding=sha(JSON.stringify([anchor,point,first.ref,first.sample.checkpointDigest]));
 const common={authorization:'STUDIO_OPERATOR',independentApprovalRequired:false,deviceWritesEnabled:false,purpose:mode};
 if(schedule){
  if(!copy){
   const prior=load(root,'copy-tested');
   check(prior.binding===binding&&prior.identity!==identity);
   verifyStorage(prior.result,'checkcopy');
   check(prior.result.reports.every(b=>b.rows.every(r=>r[2]==='VALIDATED_DISCARDED')));
  }
  const grant=checkStorageGrant(mode+'94',anchor);
  const script=scheduleScript(pair[1].snapshot);
  check(guard()===point&&grant.expires>Date.now()+45000);
  record(root,stage+'-intent',{binding,identity,issued:Date.now(),grant,script:sha(script)});
  console.error('Scheduling fixed application data allocation');
  check(run(pairedTransport(...pair),script)==='SCHEDULED\n');
  check(guard()===point&&boot(pair)===identity);
  const result=verifyStorage({...first.sample.result,...common,result:'SCHEDULED',validationOnly:false,unchanged:false,
   finished:Date.now(),storage:{scheduledKiB:33554432,applied:false}},mode);
  record(root,stage+'-scheduled',{binding,identity,result});
  return result;
 }
 const prior=load(root,stage+'-scheduled');
 verifyStorage(prior.result,'grow'+stage);
 check(prior.binding===binding&&prior.identity!==identity&&prior.result.finished<first.sample.result.started);
 let reports,last;
 try{
  console.error('Repeating 18 fixed provisioning requests');
  reports=await maintenanceRequests(first.sample.inputs,true);
 }finally{
  last=observe();
  requireStable(first.sample,last.sample);
  check(same(first.ref,last.ref)&&last.identity===identity&&last.point===point&&same(volume,last.volume));
 }
 const result=verifyStorage({...last.sample.result,...common,started:first.sample.result.started,
  volume,restarted:true,provisioned:false,licenseVerified:false,reports},mode);
 record(root,stage+'-tested',{binding,identity,result});
 return result;
}
export function verifyStorage(r,mode){
 check(modes.includes(mode)&&r.purpose===mode&&r.checkpoint.capturedAt===1798295876219&&
  r.authorization==='STUDIO_OPERATOR'&&r.independentApprovalRequired===false&&r.deviceWritesEnabled===false);
 if(mode.startsWith('grow')){
  check(r.result==='SCHEDULED'&&r.validationOnly===false&&r.unchanged===false&&
   same(r.storage,{scheduledKiB:33554432,applied:false}));
  diagnosticFields(r,['storage']);
 }else{
  diagnosticFields(r,['provisioned','licenseVerified','reports','volume','restarted']);
  const v=r.volume;
  check(r.restarted===true&&v.directoryKiB===33554432&&v.wholeMiB>=28138&&
   same(v,parseVolume(v.directoryKiB+'\n'+v.filesystemKiB+'\n'+v.blockBytes+' '+v.blocks+'\n')));
  verifyProvisionReports(r,true);
 }
 return r;
}
