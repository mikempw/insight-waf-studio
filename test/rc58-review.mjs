import {diagnoseUpdates} from '../lib/update-signals.mjs';
import {diagnose,driftReport} from '../lib/drift-diagnosis.mjs';
// Read-only disposition evidence for the two retired lab fixtures.
// No credentials, address lists or baseline exports enter the MCP message.
import {DatabaseSync} from 'node:sqlite';
import {userInfo} from 'node:os';
import {isIPv4} from 'node:net';
import {lstatSync,readFileSync,realpathSync} from 'node:fs';
import {createHash,randomUUID} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import assert from 'node:assert/strict';
import {assessRequalification} from '../lib/requalification.mjs';
import {incidentReview} from '../lib/incident-review.mjs';
import {lockScript} from './rc59-pair.mjs';
import {labJournal} from './rc57-authority.mjs';

const sha=value=>createHash('sha256').update(value).digest('hex');
const digest=value=>typeof value==='string'&&/^[0-9a-f]{64}$/.test(value);
const rows=(db,sql)=>db.prepare(sql).all();
export function compareIncidents(archive,current,targets){
 assert.equal(targets.length,2);
 for(const key of ['host','mac','id','name','running']){
  assert.equal(new Set(targets.map(t=>t[key])).size,2);
 }
 const expected=targets.map(t=>{
  assert.ok(isIPv4(t.host)&&Number.isSafeInteger(t.id)&&t.id>0&&digest(t.running));
  assert.match(t.name,/^[A-Za-z0-9-]+$/);
  assert.match(t.mac,/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/);
  assert.match(t.modules,/^(asm|apm),ltm$/);
  return sha(t.host);
 });
 const trace=[];
 for(const [table,order] of [['rehearsals','scope'],['rehearsal_events','seq'],
   ['recovery_authorities','scope'],['rehearsal_clock','singleton']]){
  const sql='SELECT * FROM '+table+' ORDER BY '+order;
  const before=rows(archive,sql);
  assert.deepEqual(rows(current,sql),before);
  trace.push(before);
 }
 assert.equal(rows(current,'SELECT scope FROM recovery_plans').length,0);
 const [trials,events,pins]=trace;
 const held=trials.filter(t=>!['VERIFIED','RECOVERED_FAILURE','CANCELLED'].includes(t.state));
 assert.deepEqual(held.map(t=>t.target).sort(),expected.sort());
 for(const t of held){
  assert.ok(t.state==='QUARANTINED'&&t.author==='fixture-operator'&&t.reviewer==='fixture-reviewer'&&digest(t.scope));
  const history=events.filter(e=>e.scope===t.scope);
  assert.deepEqual(history.map(e=>e.event),['APPROVED','STARTED','APPLYING','QUARANTINED']);
  assert.ok(history.every((e,i)=>Number.isSafeInteger(e.at)&&e.at>0&&(!i||e.at>=history[i-1].at)));
 }
 assert.equal(pins.length,1);
 assert.ok(held.some(t=>t.scope===pins[0].scope)&&digest(pins[0].challenge)&&pins[0].evidence===null);
 return sha(JSON.stringify(trace));
}

export function compareBaseline(target,first,runtime,last){
 assert.equal(first,last);
 assert.equal(runtime,'EMPTY '+target.mac);
 const prefix=target.mac+' '+target.modules+' 17.5.1.6 0.0.25 nominal Standalone '+target.running+' ';
 assert.ok(first.startsWith(prefix));
 assert.match(first.slice(prefix.length),/^[a-f0-9]{64} [a-f0-9]{64}$/);
 return sha(first);
}

// The historical digest binds both device observations to this manifest
// (including VM mapping and pinned SSH keys) and the original journal.
export function compareHistory(previous,anchor,incident,observations){
 const {challenge,started,finished,evidence}=previous;
 assert.ok(digest(anchor)&&digest(incident)&&observations.length===2&&observations.every(digest));
 assert.ok(evidence===sha(JSON.stringify([challenge,anchor,incident,observations,started,finished])));
 return true;
}

function privateFile(path){
 const s=lstatSync(path);
 assert.ok(realpathSync(path)===path&&s.isFile()&&s.uid===process.getuid()&&s.nlink===1&&(s.mode&0o7777)===0o600);
 return readFileSync(path);
}
function inspect(host,socket,script){
 assert.ok(isIPv4(host)&&/^\/[a-zA-Z0-9_.\/-]+$/.test(socket));
 const st=lstatSync(socket);
 assert.ok(st.isSocket()&&st.uid===process.getuid()&&(st.mode&0o077)===0);
 const result=spawnSync('/usr/bin/ssh',['-T','-F','/dev/null','-S',socket,'-oBatchMode=yes',
  '-oProxyCommand=false','--','root@'+host,'bash -s'],{input:script,encoding:'utf8',timeout:20000,maxBuffer:4096});
 assert.equal(result.status,0);
 return result.stdout.trim();
}

export function review(host,pins,sockets,anchor,trial,previous,requalify=false,serverAuthority){
 return inspectPair(host,pins,sockets,anchor,trial,previous,requalify,serverAuthority,false);
}
// The caller supplies the fixed comparison implementation from the RC.88
// test controller. Private samples never go to the MCP result.
export function reviewPair(host,pins,sockets,anchor,compare,validationOnly=false){
 assert.equal(typeof compare,'function');
 return inspectPair(host,pins,sockets,anchor,undefined,undefined,false,undefined,compare,validationOnly);
}
export function reviewDrift(host,pins,sockets,anchor,mode='drift73'){
 assert.ok(['drift73','updates74'].includes(mode));
 return inspectPair(host,pins,sockets,anchor,undefined,undefined,false,undefined,mode);
}
function inspectPair(host,pins,sockets,anchor,trial,previous,requalify,serverAuthority,diagnostic,validationOnly=false){
 const base=userInfo().homedir+'/.local/state/insight-studio/rc57-incidents/';
 const manifest=privateFile(base+'expectations.json');
 assert.ok(digest(anchor)&&sha(manifest)===anchor);
 const {archive,controller,targets,pins:trusted}=JSON.parse(manifest);
 assert.equal(host,targets[0].host);
 assert.ok(!targets.some(t=>t.host===controller));
 assert.equal(sha(readFileSync(pins)),trusted);
 assert.equal(sockets.length,3);
 assert.equal(new Set(sockets.map(p=>realpathSync(p))).size,3);
 const backup=base+'rc50.sqlite';
 assert.equal(sha(privateFile(backup)),archive);
 const current=labJournal();
 const check=()=>{
  const dbs=[];
  try{
   for(const path of [backup,current]){
    const db=new DatabaseSync(path,{readOnly:true});
    dbs.push(db);
    db.exec('PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; BEGIN');
    assert.equal(db.prepare('PRAGMA integrity_check').get().integrity_check,'ok');
   }
   return compareIncidents(...dbs,targets);
  }finally{for(const db of dbs)db.close()}
 };
 const challenge=randomUUID(),started=Date.now(),incident=check();
 const vmCheck=()=>targets.map(t=>{
  const value=inspect(controller,sockets[2],`set -eo pipefail
qm status ${t.id} | grep -qx 'status: running'
qm config ${t.id} --current | awk '/^name: /{print $2} /^net0: /{split($2,a,/[=,]/); print tolower(a[2])} /^lock: /{exit 1}'
`);
  assert.equal(value,t.name+'\n'+t.mac);
  return value;
 });
 const mapping=vmCheck();
 if(trial){
  // Check both devices against the archived inventory before placing
  // ephemeral reservations, then observe them again during contention.
  review(host,pins,sockets,anchor);
  return trial((i,owner,verb)=>inspect(targets[i].host,sockets[i],lockScript(targets[i].mac,owner,verb)),
    ()=>review(host,pins,sockets,anchor));
 }
 const updates=diagnostic==='updates74'||typeof diagnostic==='function';
 const script=['../offline/src/probe.sh','rc58-baseline.sh',...(diagnostic?['rc73-drift.sh']:[]),...(updates?['rc74-signals.sh']:[])].map(f=>
   readFileSync(new URL(f,import.meta.url),'utf8').replaceAll('\r\n','\n')).join('\n');
 let reader=script;
 if(validationOnly&&typeof diagnostic==='function'){
  const filter=readFileSync(new URL('rc88-update-status.sh',import.meta.url),'utf8').replaceAll('\r\n','\n');
  const marker='echo "$candidate $configured"';
  assert.equal(script.split(marker).length,2);
  reader=script.replace(marker,()=>filter+'\n'+marker);
 }
 const capture=phase=>targets.map((t,i)=>inspect(t.host,sockets[i],'set -- '+phase+'\n'+reader));
 const first=capture('configured'),runtime=capture('runtime'),last=capture('configured');
 const observations=targets.map((t,i)=>(updates?diagnoseUpdates:diagnostic?diagnose:compareBaseline)(t,first[i],runtime[i],last[i]));
 assert.deepEqual(vmCheck(),mapping);
 assert.equal(check(),incident);
 assert.equal(sha(privateFile(backup)),archive);
 assert.equal(sha(privateFile(base+'expectations.json')),anchor);
 assert.equal(sha(readFileSync(pins)),trusted);
 if(diagnostic){
  // Verify the manifest against the original evidence using only the
  // archived full digests and the unchanged scoped LTM and network hashes.
  const raw=readFileSync(new URL('./rc58-live.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
  assert.equal(sha(raw),'6c00b625c01b8715370e1d2d8753e4f9917235a5b755365ae8f0bd17efa06739');
  const archived=targets.map((t,i)=>{
   const fields=first[i].split('\n')[0].split(' ');
   assert.equal(fields.length,9);
   fields[6]=t.running;
   return sha(fields.join(' '));
  });
  compareHistory(JSON.parse(raw),anchor,incident,archived);
  if(typeof diagnostic==='function')return diagnostic({challenge,started,finished:Date.now(),anchor,
   incident,targets,mapping,first,runtime,last,previous:JSON.parse(raw)});
  const elapsed=Date.now()-started;
  assert.ok(elapsed>0&&elapsed<60000);
  const report=driftReport(observations);
  if(updates)report.purpose='diagnose-update-signals';
  return report;
 }
 const historical=previous&&compareHistory(previous,anchor,incident,observations);
 const finished=Date.now();
 assert.ok(finished>started&&finished-started<60000);
 const observation={result:'OBSERVED',purpose:'empty-lab-baseline',challenge,
  evidence:sha(JSON.stringify([challenge,anchor,incident,observations,started,finished])),
  started,finished,matchedDevices:2,unchanged:true,configuredObjects:0,runtimeObjects:0,
  quarantines:2,historicalRecoveryVerified:false,exclusiveWriterProven:false,
  reentryAuthorized:false,deploymentEnabled:false};
 if(requalify){
  assert.equal(historical,true);
  const context={observation,anchor,incident,observations,previous};
  const authority=typeof serverAuthority==='function'?serverAuthority(structuredClone(context)):serverAuthority;
  const assessment=assessRequalification(current,context,authority);
  assert.ok(assessment.quarantines===2&&!assessment.reentryAuthorized&&!assessment.deploymentEnabled);
  if(!serverAuthority)assert.equal(assessment.status,'HOLD');
  return {...observation,historicalBaselineMatched:true,source:'rc58',assessment};
 }
 return {...observation,decision:incidentReview(observation),
  ...(historical?{historicalBaselineMatched:true,source:'rc58'}:{})};
}
