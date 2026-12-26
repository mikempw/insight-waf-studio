import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {openRecovery} from './rc91-recovery.mjs';
import {mkdirSync} from 'node:fs';
import {captureScript} from './rc88-preserve.mjs';
import {filenames,sealSaved,openSaved,validateSaved,sha,writePrivate,verifyBundle} from '../lib/rc88-saved-config.mjs';
import {isInspection} from './rc57-authority.mjs';

const linux={skip:process.platform!=='linux'};
test('four saved files restore to exact bytes with only the original slot, tag, key and manifest',linux,t=>{
 const parent=mkdtempSync(tmpdir()+'/rc88-saved-');
 t.after(()=>rmSync(parent,{recursive:true,force:true}));
 const base={schema:1,id:randomUUID(),inventory:sha('pair'),incident:sha('incident'),state:sha('state')};
 const dir=parent+'/saved-'+base.id;
 mkdirSync(dir,{mode:0o700});
 const files=[],key=randomBytes(32);
 for(const slot of [0,1])for(const name of filenames){
  const data=randomBytes(512),binding={...base,slot,name};
  const frame=Buffer.concat([Buffer.from(data.length+' '+sha(data)+'\n'),data]);
  assert.deepEqual(validateSaved(frame),data);
  assert.throws(()=>validateSaved(frame.subarray(0,-1)));
  const bytes=sealSaved(data,key,binding);
  assert.ok(!bytes.includes(data));
  assert.throws(()=>openSaved(bytes,key,{...binding,slot:1-slot}));
  assert.deepEqual(openSaved(bytes,key,binding),data);
  writePrivate(dir+'/'+slot+'-'+name+'.enc',bytes);
  files.push({encrypted:sha(bytes),size:data.length,sha256:sha(data)});
  bytes[bytes.length-1]^=1;
  assert.throws(()=>openSaved(bytes,key,binding));
 }
 const manifest=Buffer.from(JSON.stringify({...base,files}));
 writePrivate(dir+'/manifest.json',manifest);
 const pin=sha(manifest);
 const proof=parent+'/proof.json',binding={inventory:base.inventory,journalDigest:base.incident};
 const receipt={id:base.id,pin,result:'OBSERVED',purpose:'saved-pair',savedFiles:4,byteRestoreChecked:true};
 writePrivate(proof,Buffer.from(JSON.stringify(receipt)));
 assert.deepEqual(openRecovery(parent,proof,key,binding).files,files);
 for(const field of ['inventory','journalDigest'])
  assert.throws(()=>openRecovery(parent,proof,key,{...binding,[field]:sha('other')}));
 for(const patch of [{pin:sha('other')},{savedFiles:3},{byteRestoreChecked:false},{id:'../elsewhere'}]){
  writeFileSync(proof,JSON.stringify({...receipt,...patch}));
  assert.throws(()=>openRecovery(parent,proof,key,binding));
 }
 assert.equal(verifyBundle(dir,key,pin,base.id).completeApplianceBackup,false);
 assert.throws(()=>verifyBundle(dir,randomBytes(32),pin,base.id));
 assert.throws(()=>verifyBundle(dir,key,sha('wrong'),base.id));
 writeFileSync(dir+'/1-bigip_base.conf.enc',Buffer.from('tampered'));
 assert.throws(()=>verifyBundle(dir,key,pin,base.id));
});
test('only the two fixed saved paths are allowed and the script checks channel identity',linux,()=>{
 const binding={modules:'asm,ltm',snapshot:'17.5.1.6 0.0.25 nominal Standalone'+(' '+'a'.repeat(64)).repeat(3)};
 const mac='02:00:00:00:00:01';
 assert.ok(isInspection('preserve88'));
 assert.ok(!isInspection('preserve88-write'));
 for(const name of filenames){
  const script=captureScript(binding,mac,name);
  assert.equal(spawnSync('/bin/bash',['-n'],{input:script}).status,0);
  assert.ok(script.includes(mac)&&script.includes(binding.snapshot));
  assert.doesNotMatch(script,/tmsh .*\b(save|load|modify|delete|create)\b/);
 }
 assert.throws(()=>captureScript(binding,mac,'../bigip.conf'));
 assert.throws(()=>captureScript(binding,'x',filenames[0]));
});
test('anonymous pipe only, exact key length and no key output',linux,()=>{
 for(const length of [0,31,32,33]){
  const r=spawnSync('/bin/bash',['-c',`head -c ${length} /dev/urandom | node --input-type=module -e 'import {readBackupKey} from "./lib/rc88-saved-config.mjs";readBackupKey().fill(0)' 3<&0 </dev/null`]);
  assert.equal(r.status===0,length===32);
  assert.equal(r.stdout.length,0);
 }
});
test('in-memory exercise refuses eligibility on both profiles including successful rehearsal',linux,()=>{
 const result=spawnSync(process.execPath,['scripts/rc88-requalify.mjs','drill'],{encoding:'utf8'});
 assert.equal(result.status,1);
 const report=JSON.parse(result.stdout);
 assert.equal(report.synthetic,true);
 for(const k of ['deviceContacted','rollbackVerified','serviceRecoveryVerified','deploymentEnabled','reentryAuthorized']){
  assert.equal(report[k],false);
 }
 assert.equal(report.exercises.length,14);
 for(const label of ['asm-ltm','apm-ltm']){
  const rows=report.exercises.filter(r=>r.profile===label);
  assert.deepEqual(rows.map(r=>r.outcome),['REHEARSED','RECOVERED_FAILURE','RECOVERED_FAILURE','QUARANTINED','QUARANTINED',
   'RECOVERED_FAILURE','RECOVERED_FAILURE']);
  for(const row of rows){
   assert.equal(row.service,row.outcome);
   assert.equal(row.applied,1);
   assert.equal(row.inverses,row.fault==='no-change'?0:1);
   assert.equal(row.priority,row.fault==='stuck'?15:5);
   if(row.outcome!=='QUARANTINED')assert.equal(row.reads,row.fault==='no-change'?5:6);
   if(row.fault==='none'||row.fault==='lost-inverse'){
    assert.deepEqual(row.probes,['baseline','changed','restored']);
   }
   if(row.fault==='no-change')assert.deepEqual(row.probes,['baseline','restored']);
  }
 }
 assert.equal(spawnSync(process.execPath,['scripts/rc88-requalify.mjs','drill','extra']).status,2);
});

import preserved from './rc88-preservation.json' with {type:'json'};
import comparisons from './rc88-controller-comparisons.json' with {type:'json'};
test('recorded saved-file comparison preserves both holds and does not qualify device recovery',()=>{
 const {started,finished,evidence}=preserved.comparison;
 assert.ok(started>comparisons[1].finished&&finished>started);
 assert.equal(new Date(finished).toISOString(),'2026-12-23T21:08:34.754Z');
 assert.ok(!comparisons.some(r=>r.evidence===evidence));
 assert.deepEqual(preserved,{comparison:{...comparisons[1],started,finished,evidence},savedFiles:4,
  byteRestoreChecked:true,completeApplianceBackup:false,journal:{rehearsals:16,events:109,quarantined:2,dispositions:0}});
});
