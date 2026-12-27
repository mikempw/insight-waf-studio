// Filesystem capacity and free blocks are different quantities. Only record
// the mounted filesystem size. Validate the disposition independently via MCPD.
import {isDeepStrictEqual as same} from 'node:util';
import {lstatSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {pairedTransport} from './rc88-singletons.mjs';
import {measureReturn,diagnosticFields} from './rc91-maintenance.mjs';
import {requireStable} from './rc91-local-admission.mjs';
import {maintenanceRequests,verifyProvisionReports} from './rc91-provision-check.mjs';

const check=x=>{if(!x)throw Error('Application data volume observation incomplete')};
export const volumeScript=`set -eo pipefail
export LC_ALL=C
tmsh -q show sys disk directory </dev/null | awk '
 $1=="/appdata" && $2~/^[0-9]+$/ && $3=="-"{print $2; hits++}
 END{if(hits!=1)exit 1}'
df -kP /appdata | awk 'NR==2 && $6=="/appdata" && $2~/^[0-9]+$/ {print $2; hits++} END{if(hits!=1 || NR!=2)exit 1}'
stat -f -c '%S %b' /appdata
`;
export function parseVolume(text){
 check(typeof text==='string'&&/^[1-9]\d*\n[1-9]\d*\n[1-9]\d* [1-9]\d*\n$/.test(text));
 const [directoryKiB,filesystemKiB,blockBytes,blocks]=text.trim().split(/\s/).map(Number);
 check([directoryKiB,filesystemKiB,blockBytes,blocks,blockBytes*blocks].every(Number.isSafeInteger)&&
  blockBytes===4096&&blockBytes*blocks===filesystemKiB*1024&&filesystemKiB<directoryKiB);
 return {directoryKiB,filesystemKiB,blockBytes,blocks,wholeMiB:Math.floor(filesystemKiB/1024)};
}
export function readVolume(pair){
 const fixed=pairedTransport(...pair);
 const st=lstatSync(fixed[1]);
 check(st.isSocket()&&st.uid===process.getuid()&&(st.mode&0o077)===0);
 const r=spawnSync('/usr/bin/ssh',[...fixed,'bash -s'],{input:volumeScript,encoding:'utf8',
  timeout:20000,stdio:['pipe','pipe','ignore'],maxBuffer:1024});
 check(!r.error&&r.status===0);
 return parseVolume(r.stdout);
}
export async function appdataPair(inspect,root,key,socket,anchor){
 const observe=()=>{
  const sample=inspect();
  const ref=measureReturn(sample,root,key,socket,anchor);
  const volumes=sample.inputs.map(readVolume);
  return {sample,ref,volumes};
 };
 const first=observe();
 let reports,last;
 try{
  console.error('Checking resource requests with measured filesystem capacity');
  reports=await maintenanceRequests(first.sample.inputs,true);
 }finally{
  last=observe();
  requireStable(first.sample,last.sample);
  check(same(first.ref,last.ref)&&same(first.volumes,last.volumes));
 }
 return verifyAppdata({...last.sample.result,started:first.sample.result.started,purpose:'appdata',
  authorization:'STUDIO_OPERATOR',independentApprovalRequired:false,deviceWritesEnabled:false,
  provisioned:false,licenseVerified:false,reports,volumes:last.volumes});
}
export function verifyAppdata(result){
 diagnosticFields(result,['provisioned','licenseVerified','reports','volumes']);
 check(result.purpose==='appdata'&&result.checkpoint.capturedAt===1798295876219&&
  Array.isArray(result.volumes)&&result.volumes.length===2);
 for(const [i,v] of result.volumes.entries()){
  check(v.directoryKiB===[66060288,26128384][i]&&
   same(v,parseVolume(v.directoryKiB+'\n'+v.filesystemKiB+'\n'+v.blockBytes+' '+v.blocks+'\n')));
 }
 return verifyProvisionReports(result,true);
}
