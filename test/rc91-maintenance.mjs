import {verifyProvisionReports,maintenanceRequests} from './rc91-provision-check.mjs';
import {spawnSync} from 'node:child_process';
import {lstatSync} from 'node:fs';
import {isDeepStrictEqual as same} from 'node:util';
import {pairedTransport} from './rc88-singletons.mjs';
import {resizeScript} from './rc91-resize-trace.mjs';
import {diskListing} from './rc91-disk-readback.mjs';
import {diskObservation,requireStable,stableInspection,checkHeldProfile,checkDiskMismatch} from './rc91-local-admission.mjs';
import {validatedProbe} from './rc91-transient-trial.mjs';
import {repeatHeld,checkHeld} from './rc91-held-repeat.mjs';
import {exactFields} from '../lib/incident-review.mjs';
import {guardCopy} from './rc92-copy.mjs';
import {maintenanceReference,checkCopyReference} from '../lib/rc91-maintenance.mjs';

const originalCapture=1798295876219;
const check=x=>{if(!x)throw Error('Maintenance observation incomplete')};
// No private key file is opened. Only metadata and the literal inventory
// name are used on the VE. Do not return the name to the operator.
const inventory=String.raw`/usr/bin/python - <<'PY'
from __future__ import print_function
import subprocess, re, os
def listing(scope):
 return subprocess.check_output(["tmsh","-q","-c","cd /; list "+scope],stderr=open("/dev/null","wb")).splitlines()
def canonical(n):
 return n if n.startswith("/") else ("/" if "/" in n else "/Common/")+n
def select(lines):
 out=[]
 active=False
 for l in lines:
  if l.startswith("sys file ssl-key "):
   active=True
   obj=[canonical(l.split()[3]),{}]
   out.append(obj)
  elif not l.startswith(" "):active=False
  elif active and len(l.split())>1:
   k,v=l.strip().split(None,1)
   if k in obj[1]:sys.exit(1)
   obj[1][k]=v
 result=[(n,a) for n,a in out if a.get("passphrase","").startswith("$M$")]
 if len(result)!=1:sys.exit(2)
 return result[0]
import sys
s=open("/config/bigip.conf").read().splitlines()+open("/config/bigip_base.conf").read().splitlines()
live=listing("recursive")
n,a=select(s)
m,b=select(live)
o,c=select(listing("sys file ssl-key recursive all-properties"))
leaf=n.split("/")[-1]
certs=[canonical(l.split()[3]) for l in listing("sys file ssl-cert recursive") if l.startswith("sys file ssl-cert ")]
import hashlib
def need(ok):
 if not ok:sys.exit(3)
need(n==m==o and re.match(r"^/Common/[A-Za-z0-9_][A-Za-z0-9._-]{0,99}\.key$",n))
need(certs.count(n[:-4]+".crt")==1 and c["security-type"]=="password")
need(c["key-type"]=="rsa-private" and int(c["key-size"])>=2048)
need(re.match(r"^[A-Za-z0-9]+:[0-9]+:[0-9a-f]+$",c["checksum"]))
need(a["revision"]==b["revision"]==c["revision"] and a["source-path"]==b["source-path"]==c["source-path"])
need(a["passphrase"]!=b["passphrase"] and b["passphrase"]==c["passphrase"])
path=a["cache-path"]
need(path.startswith("/config/filestore/") and os.path.realpath(path)==path and os.path.isfile(path))
need(os.path.getsize(path)==int(c["size"])>0)
hits=[l for l in live if leaf in l]
need(len(hits)==3 and sum(l.startswith("sys crypto key ") for l in hits)==1 and sum(l.startswith("sys file ssl-key ") for l in hits)==1 and sum(l.startswith("    source-path ") for l in hits)==1)
need(not any("studio91_check_binding" in l for l in live))
meta=[n,path]+[c[k] for k in ("checksum","revision","source-path","size","security-type","key-size","key-type")]
print(hashlib.sha256("\n".join(meta).encode("utf8")).hexdigest())
print(n)
PY`;
function run(pair,script){
 const fixed=pairedTransport(...pair);
 const st=lstatSync(fixed[1]);
 check(st.isSocket()&&st.uid===process.getuid()&&(st.mode&0o077)===0);
 // Keep the fixed command stream separate from TMSH standard input.
 const command="/bin/bash -c '"+script.replaceAll("'","'\\''")+"'";
 const r=spawnSync('/usr/bin/ssh',[...fixed,command],{
  input:pair[1].snapshot+'\n',stdio:['pipe','pipe','ignore'],encoding:'utf8',timeout:90000,maxBuffer:2048
 });
 if(r.status!==0||r.error)console.error('Maintenance probe stopped',r.status??'transport');
 check(r.status===0&&!r.error);
 return r.stdout;
}
export async function serviceProbe(pair,ssl){
 const {serviceScript}=await import('./rc94-service-check.mjs');
 const script=serviceScript();
 const {sha}=await import('../lib/rc88-saved-config.mjs');
 check(sha(script)==='efbfa960ae38e58c1f70a3c66f550a8a9a150790098c87354b4f1d00409599a8');
 const stdout=run(pair,script);
 if(!ssl)return {stdout};
 const snapshot=pair[1].snapshot;
 return {stdout,ssl:parseSSLPair(run(pair,bindingScript(snapshot)),snapshot)};
}
export function metadataScript(copy=false){
 return resizeScript(copy)+`
meta=$( ${inventory}
) || exit 79
printf '%s\\n' "\${meta%%$'\\n'*}"
`;
}
// The two encrypted references stay in the guest shell. They are sent
// verbatim to the local TMSH PTY only, never to a subprocess command line,
// device output, the controller, Git or a browser. Do not decrypt them.
const protectedInventory=inventory.replace('print(n)\nPY',String.raw`print(n)
for value in (a["passphrase"],b["passphrase"]):
 need(re.match(r"^\$M\$[A-Za-z0-9+/=._$-]{10,320}$",value))
 print(value)
PY`);
export function bindingScript(expected){
 check(/^17\.5\.1\.6 0\.0\.25 nominal Standalone(?: [0-9a-f]{64}){3}$/.test(expected));
 return 'IFS= read -r -t 10 expected || exit 69\n'+validatedProbe()+`
set -eo pipefail
unset LC_ALL
[[ "$mode" = PTY && "$first" = "$expected" ]] || exit 75
set +x
ulimit -c 0
meta=$( ${protectedInventory}
) || exit 79
mapfile -t fields <<< "$meta"
unset meta
[[ "\${#fields[@]}" = 4 ]] || exit 80
key=\${fields[1]}
[[ "$key" =~ ^/Common/[A-Za-z0-9_][A-Za-z0-9._-]{0,99}\\.key$ ]] || exit 80
cert=\${key%.key}.crt
[[ "$(snapshot)" = "$first" ]] || exit 78
for index in 2 3; do
 result=$(interactive_check "create ltm profile client-ssl /Common/studio91_check_binding defaults-from /Common/clientssl cert-key-chain replace-all-with { studio91 { cert $cert key $key passphrase \${fields[$index]} } }") || { case "$result" in STAGE) exit 81;; SUBMIT) exit 82;; DISCARD) exit 83;; *) exit 84;; esac; }
 [[ "$(snapshot)" = "$first" ]] || exit 78
 case "$result" in CLEAN|INCONCLUSIVE|"REJECTED "01??????:3) echo "$result";; *) exit 85;; esac
done
unset fields
`;
}
export function parseSSLPair(stdout,snapshot){
 const lines=stdout.split('\n');
 check(lines.length===4&&lines[0]==='PTY '+snapshot&&lines[3]==='');
 return lines.slice(1,3).map(s=>{
  check(/^(CLEAN|INCONCLUSIVE|REJECTED 01[0-9a-fA-F]{6}:3)$/.test(s));
  return s==='CLEAN'?'VALIDATED_DISCARDED':s;
 });
}
function measure(sample,layout,root,key,capture,diagnostic=null){
 const copy=diagnostic==='trial124',expanded=diagnostic==='expanded';
 const {result,inputs,current}=sample;
 if(diagnostic){
  check(!capture&&(copy||expanded||diagnostic==='return114'));
  check(copyObservation(result)===Boolean(sample.peerBeforeStatus));
 }else diskObservation(result);
 check(result.purpose==='checkpoint-compare'&&result.checkpoint.capturedAt===originalCapture&&
   Date.now()-result.finished<10000&&inputs.length===2&&inputs[0][1].host!==inputs[1][1].host&&
   inputs.every(([,b],i)=>b.modules===result.profiles[i].modules));
 const disks=inputs.map(pair=>diskListing(...pair));
 check(same(disks.map(d=>[d.sizeMiB,d.freeMiB,d.usedMiB,d.reservedMiB,d.configKiB]),
  [[125952,12020,113712,0,2273280],expanded?[116736,32904,83612,0,6291456]:copy?[126976,50396,76360,0,6291456]:[116736,40156,76360,0,6291456]]));
 const values=run(inputs[1],metadataScript(expanded?'expanded':copy)).split('\n');
 check(values.length===6&&values.pop()===''&&values.every(s=>/^[0-9a-f]{64}$/.test(s))&&
  values[0]===inputs[1][1].snapshot.split(' ')[4]&&new Set(values).size===5);
 const observed=values[3];
 if(capture)check(observed===layout);
 const ref=diagnostic?checkCopyReference(root,key,sample,observed,values[4]):
  maintenanceReference(root,key,sample,observed,values[4],capture);
 check(current.finished===result.finished);
 return ref;
}
export async function maintenancePair(inspect,root,key,mode,layout){
 const capture=mode==='postcapture';
 check(capture||['postfixes','postheld','postcompare','postssl','postcapacity','postprovision'].includes(mode));
 const first=inspect();
 const ref=measure(first,layout,root,key,capture);
 let last=first,ssl=null,reports,settings,repeat;
 if(mode==='postheld'||mode==='postfixes'||mode==='postssl'||mode==='postcapacity'||mode==='postprovision'){
  try{
   if(mode==='postheld'||mode==='postfixes'){
    repeat=await repeatHeld(first.inputs,mode);
   }else if(mode==='postssl'){
    const pair=first.inputs[1],snapshot=pair[1].snapshot;
    console.error('Checking the resident SSL binding');
    const out=run(pair,bindingScript(snapshot));
    settings=parseSSLPair(out,snapshot);
    ssl=settings[0]===settings[1]?settings[0]:'INCONCLUSIVE';
    console.error('Both SSL transactions discarded');
   }else{
    reports=await maintenanceRequests(first.inputs,mode==='postcapacity');
   }
  }finally{
   last=inspect();
   console.error('Comparing both reference files');
   const next=measure(last,null,root,key,false);
   requireStable(first,last);
   check(same(ref,next));
   console.error('Paired reference stable');
  }
 }
 return {...last.result,started:first.result.started,purpose:mode,authorization:'STUDIO_OPERATOR',
  deviceWritesEnabled:false,independentApprovalRequired:false,maintenance:{capturedAt:ref.at,comparison:capture?'PENDING':'MATCH',
   layoutMatched:true,metadataMatched:true,passphraseRepresentationDifferent:true,
   sslBinding:ssl,...(settings?{savedAndRunning:settings}:{}),serviceVerified:false},...(repeat?{repeat}:{}),...(reports?{reports,provisioned:false,licenseVerified:false}:{})};
}

export function verifyMaintenance(result,mode){
 diskObservation(result);
 check(['postfixes','postheld','postcapture','postcompare','postssl','postcapacity','postprovision'].includes(mode)&&result.purpose===mode&&
  result.authorization==='STUDIO_OPERATOR'&&result.independentApprovalRequired===false&&result.deviceWritesEnabled===false);
 const {capturedAt,sslBinding}=result.maintenance,capture=mode==='postcapture';
 check(result.checkpoint.capturedAt===originalCapture&&Number.isSafeInteger(capturedAt)&&capturedAt>result.checkpoint.capturedAt&&
  (capture?capturedAt===result.finished:capturedAt<result.started)&&
  (mode==='postssl'?/^(VALIDATED_DISCARDED|INCONCLUSIVE|REJECTED 01[0-9a-fA-F]{6}:3)$/.test(sslBinding):sslBinding===null));
 const settings=result.maintenance.savedAndRunning;
 if(mode==='postssl'){
  check(Array.isArray(settings)&&settings.length===2&&settings.every(s=>typeof s==='string'&&/^(VALIDATED_DISCARDED|INCONCLUSIVE|REJECTED 01[0-9a-fA-F]{6}:3)$/.test(s)));
  check(sslBinding===(settings[0]===settings[1]?settings[0]:'INCONCLUSIVE'));
 }
 check(same(result.maintenance,{capturedAt,comparison:capture?'PENDING':'MATCH',
  layoutMatched:true,metadataMatched:true,passphraseRepresentationDifferent:true,sslBinding,...(mode==='postssl'?{savedAndRunning:settings}:{}),serviceVerified:false}));
 if(mode==='postcapacity'||mode==='postprovision')verifyProvisionReports(result,mode==='postcapacity');
 else check(result.reports===undefined);
 if(mode==='postheld'||mode==='postfixes')checkHeld(result.repeat,mode);
 else check(result.repeat===undefined);
 return result;
}

const trialDisk={temporaryGiB:124,originalGiB:114,freeMiB:50396,originalUnwritten:true,maintenanceMatched:false};
export async function copyPair(inspect,root,key,socket,anchor){
 const observe=()=>{
  const sample=inspect();
  console.error('Checking copy geometry and encrypted reference');
  const ref=measure(sample,null,root,key,false,'trial124');
  console.error('Checking copy origin and inactive original disk');
  guardCopy(root,socket,anchor);
  return {sample,ref};
 };
 const first=observe();
 let reports,last;
 try{
  console.error('Checking fixed provisioning combinations on the temporary copy and peer');
  reports=await maintenanceRequests(first.sample.inputs,true);
 }finally{
  last=observe();
  requireStable(first.sample,last.sample);
  check(first.ref.copyOnly===true&&same(first.ref,last.ref));
 }
 return verifyCopy({...last.sample.result,started:first.sample.result.started,purpose:'trial124',
  authorization:'STUDIO_OPERATOR',independentApprovalRequired:false,deviceWritesEnabled:false,
  provisioned:false,licenseVerified:false,reports,copy:{...trialDisk}});
}
export function copyObservation(result){
 stableInspection(result);
 return checkCopyMismatch(result);
}
function checkCopyMismatch(result){
 if(result.profiles[0].drift==='RAW_MATCH'){
  checkDiskMismatch(result);
  return false;
 }
 check(result.checkpoint.comparison==='DRIFT'&&result.archiveStateMatched===null&&
  same(result.profiles.map(p=>p.drift),['SOFTWARE_UPDATE_STATUS_ONLY','UNEXPLAINED_DRIFT'])&&
  same(result.checkpoint.compared,[
   {modules:'asm,ltm',runningMatched:false,readbackMatched:false},
   {modules:'apm,ltm',runningMatched:false,readbackMatched:true}
  ]));
 return true;
}
export function diagnosticFields(result,fields){
 check(exactFields(result,['result','purpose','status','validationOnly','unchanged','started','finished',
  'historicalBaselineMatched','unresolvedDrift','version','build','profiles','byteRestoreChecked',
  'archiveStateMatched','scopedBaselineMatched','quarantines','exclusiveWriterProven','rollbackVerified',
  'serviceRecoveryVerified','reentryAuthorized','deploymentEnabled','checkpoint','authorization',
  'independentApprovalRequired','deviceWritesEnabled',...fields]));
 check(exactFields(result.checkpoint,['action','capturedAt','comparison','compared']));
 if(result.purpose==='growcopy'||result.purpose==='groworiginal'){
  check(result.result==='SCHEDULED'&&result.validationOnly===false&&result.unchanged===false);
  checkHeldProfile(result);
  checkCopyMismatch(result);
 }else copyObservation(result);
}
export function verifyCopy(result){
 diagnosticFields(result,['provisioned','licenseVerified','reports','copy']);
 check(result.purpose==='trial124'&&result.checkpoint.capturedAt===originalCapture&&
  result.maintenance===undefined&&same(result.copy,trialDisk));
 verifyProvisionReports(result,true);
 return result;
}

// A reboot can change a protected representation. Compare the encrypted
// reference diagnostically, never as a raw match or a new checkpoint.
export function storageReference(sample,root,key,expanded){
 return measure(sample,null,root,key,false,expanded?'expanded':'return114');
}
export function measureReturn(sample,root,key,socket,anchor){
 const ref=measure(sample,null,root,key,false,'return114');
 guardCopy(root,socket,anchor,true);
 return ref;
}
export async function returnPair(inspect,root,key,socket,anchor){
 const observe=()=>{
  const sample=inspect();
  const ref=measureReturn(sample,root,key,socket,anchor);
  return {sample,ref};
 };
 const first=observe();
 let last,bindings;
 try{
  const pair=first.sample.inputs[1],snapshot=pair[1].snapshot;
  console.error('Validating returned SSL references');
  bindings=parseSSLPair(run(pair,bindingScript(snapshot)),snapshot);
 }finally{
  last=observe();
  requireStable(first.sample,last.sample);
  check(first.ref.copyOnly===true&&same(first.ref,last.ref));
 }
 return verifyReturn({...last.sample.result,started:first.sample.result.started,purpose:'return114',
  authorization:'STUDIO_OPERATOR',independentApprovalRequired:false,deviceWritesEnabled:false,
  returned:{diskGiB:114,temporaryAttached:false,layoutMatched:true,metadataMatched:true,
   maintenanceMatched:false,serviceVerified:false,bindings}});
}
export function verifyReturn(result){
 diagnosticFields(result,['returned']);
 const {bindings}=result.returned;
 check(result.purpose==='return114'&&result.checkpoint.capturedAt===originalCapture&&
  result.authorization==='STUDIO_OPERATOR'&&result.independentApprovalRequired===false&&result.deviceWritesEnabled===false&&
  result.maintenance===undefined&&result.copy===undefined&&result.reports===undefined&&
  Array.isArray(bindings)&&bindings.length===2&&bindings.every(v=>typeof v==='string'&&
   /^(VALIDATED_DISCARDED|INCONCLUSIVE|REJECTED 01[0-9a-fA-F]{6}:3)$/.test(v))&&
  same(result.returned,{diskGiB:114,temporaryAttached:false,layoutMatched:true,metadataMatched:true,
   maintenanceMatched:false,serviceVerified:false,bindings}));
 return result;
}
