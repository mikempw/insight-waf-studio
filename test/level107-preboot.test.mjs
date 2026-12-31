// Entirely synthetic. No real socket, grant, deployment or file writes.
import test from 'node:test';
import assert from 'node:assert/strict';
import {registerHooks} from 'node:module';
import {spawnSync} from 'node:child_process';
import {existsSync} from 'node:fs';
import {hash} from '../lib/live-verify.mjs';
import {asmScope} from './module106-grant.mjs';
import {asmCommands,asmFixture} from './module106-provision.mjs';
import {levelGuards} from './level107-lifecycle.mjs';
import {secondLevelFixture107,secondLevelProgram107} from './level107-second.mjs';
import {secondLevelScope107,secondLevelTarget107} from './level107-prerequisite.mjs';

const bytes=v=>Buffer.from(JSON.stringify(v));
const change='modify sys provision asm level minimum',restore='modify sys provision asm level nominal';
const step='level-lifecycle',key=step+'2',scope=secondLevelFixture107();
function trialData(code=hash('code'),preparedSave=false){
 const references=['asm,ltm','apm,ltm'].map((modules,i)=>({name:'F5BIGIP'+(i+1),modules,
  target:hash('192.0.2.'+(i+1)),running:hash('running'+i),boot:hash('boot'+i),
  saved:hash('saved'+i),config:hash('config'+i),point:hash('point'+i)}));
 const binding={inventory:hash('inventory'),journalDigest:hash('journal'),pair:references.map((r,i)=>[r.target,hash('scope'+i)])};
 const common={scope:'workflow94',schema:1,code,service:'qa_origin/priority/5-15-5',
  deploymentEnabled:false,disposableCopies:false,binding,references};
 const copy={...references[1],running:hash('re-encrypted on copy'),disposableCopy:true,boot:hash('copy boot'),
  point:hash('copy point'),config:hash('copy config')};
 const issued=Date.now()-700000;
 const prior={...common,issued,expires:issued+1200000,moduleTrial:copy,
  wizardFixture:asmScope('2','asm-provision',copy,asmFixture(copy,'asm-provision'))};
 const ref={...copy,modules:'asm,ltm',running:hash('prepared running'),saved:preparedSave?hash('prepared saved'):copy.saved};
 const asmRequest=hash(bytes(prior));
 const grant=structuredClone({...common,issued:prior.issued+600000,expires:prior.issued+2000000,
  asmIssued:prior.issued,asmRequest,moduleTrial:ref,wizardFixture:secondLevelScope107('2',step,ref,scope,asmRequest)});
 const {forward,inverse}=asmCommands('2','asm-provision');
 const proof={closed:bytes(prior),intent:bytes({at:prior.issued+1000,value:{step:'asm-provision',side:'2',fixture:prior.wizardFixture}}),
  result:bytes({at:prior.issued+15000,value:{result:'REQUESTED',version:'17.5.1.6',build:'0.0.25',prior:'apm,ltm',requested:'asm,ltm',
   forward:hash(forward.join('\n')),inverse:hash(inverse.join('\n')),validatedAndDiscarded:3,
   provisioningVerified:false,rollbackVerified:false,productionApproved:false,deploymentEnabled:false}})};
 return {proof,grant,ref,prior};
}

import {prebootLevelScope107,prebootLevelTarget107} from './level107-preboot.mjs';
import {levelBootProbe107,parseLevelBoot107} from './level107-boot-probe.mjs';
import {original107Rows} from './original107-diagnostic.mjs';

const get=s=>prebootLevelTarget107(s.grant,'2',step,scope,s.proof);
function seal(s){
 const {grant:g,observation}=s;
 s.proof.boot=bytes(observation);
 g.asmBootProof=hash(s.proof.boot);
 g.wizardFixture=prebootLevelScope107('2',step,g.moduleTrial,scope,g.asmRequest,g.asmBootProof);
 return s;
}
function sample(ssl=false){
 const s=trialData(hash('code'),true),{grant,prior}=s;
 const prepared=structuredClone(grant.moduleTrial);
 const returned={...prepared,boot:hash('after boot'),running:ssl?hash('new protected field'):prepared.running};
 const original=grant.references[1].saved;
 function capture(ref,offset){
  const rows=Object.fromEntries(original107Rows.map(k=>[k,k==='raw'?ref.running:k==='sslKeys'?
   hash('ssl '+ref.running):hash('component '+k)]));
  const head='PTY 17.5.1.6 0.0.25 nominal Standalone '+[ref.running,hash('ltm'),hash('net')].join(' ');
  const data=[head,'1',...Object.values(rows),'CONFIRMED '+hash('gtm')].join('\n')+'\n';
  return parseLevelBoot107(ref,original,prior.issued+offset,data);
 }
 const before=[capture(prepared,170000),capture(prepared,190000)];
 const request={at:prior.issued+210000,action:'REBOOT',result:'REQUESTED',target:prepared.target,
  boot:prepared.boot,config:prepared.config,point:prepared.point};
 const after=[capture(returned,530000),capture(returned,570000)];
 s.observation=structuredClone({before,request,after});grant.moduleTrial=returned;
 return seal(s);
}
test('preparation proof is independent of the existing same-boot path and grants no save or reboot',()=>{
 for(const ssl of [false,true]){
  const s=sample(ssl);
  assert.deepEqual(get(s),s.grant.moduleTrial);
  assert.ok(s.proof.boot.length<16384);
  assert.throws(()=>secondLevelTarget107(s.grant,'2',step,scope,s.proof));
  assert.throws(()=>prebootLevelTarget107(s.grant,'1',step,scope,s.proof));
  assert.throws(()=>prebootLevelTarget107(s.grant,'2','asm-provision',scope,s.proof));
  const command=secondLevelProgram107(get(s),s.grant.references[1].saved);
  assert.ok(command.includes('boot='+s.grant.moduleTrial.boot)&&command.includes('running='+s.grant.moduleTrial.running));
  assert.equal((command.match(/modify sys provision/g)??[]).length,2);
  assert.doesNotMatch(command,/reboot|load sys config|save sys config/i);
  const legacy=trialData();
  assert.throws(()=>prebootLevelTarget107(legacy.grant,'2',step,scope,legacy.proof));
  assert.equal(secondLevelTarget107(legacy.grant,'2',step,scope,legacy.proof),legacy.grant.moduleTrial);
 }
});
test('even a fresh proof digest cannot substitute a peer, snapshot, target, request, time, readiness or nominal capture',()=>{
 for(const mutate of [
  x=>x.before.pop(),x=>x.after.pop(),x=>x.before.reverse(),x=>x.after.reverse(),x=>delete x.request,
  x=>x.request.at=x.before[1].at,x=>x.request.action='SAVE',x=>x.request.result='SKIPPED',
  x=>x.request.boot=x.after[0].ref.boot,x=>x.request.point=hash('other'),x=>x.request.config=hash('other'),
  x=>x.request.target=hash('other'),x=>x.after[1].at=x.after[0].at,
  x=>x.after[1].prompt='REBOOT REQUIRED',x=>x.before[0].nominal=false,x=>x.before[1].ready=false,
  x=>x.before[1].ref.saved=hash('drift'),x=>x.after[1].ref.boot=hash('drift'),x=>x.before[1].ref.modules='apm,ltm',
  x=>x.after[1].ref.running=hash('other'),x=>x.after[0].gtm='ABSENT',
  x=>x.after[0].probe=x.before[0].probe,x=>x.after[0].rows.raw=hash('other'),x=>x.after[0].rows.extra='bad',
  x=>x.after.forEach(c=>c.ref.config=hash('other')),x=>x.after.forEach(c=>c.ref.point=hash('other')),
  x=>x.after.forEach(c=>c.ref.saved=hash('other')),x=>x.after.forEach(c=>c.ref.target=hash('other')),
  x=>x.after.forEach(c=>c.ref.boot=x.before[0].ref.boot),x=>x.after.forEach(c=>c.rows.rest=hash('other'))
 ]){
  const s=sample();mutate(s.observation);seal(s);assert.throws(()=>get(s));
 }
 for(const mutate of [
  s=>s.grant.code=hash('unrelated'),s=>s.grant.asmIssued++,s=>s.grant.asmBootProof=hash('other'),
  s=>s.grant.references[0].saved=hash('other'),s=>s.proof.intent=bytes({}),s=>s.proof.result=bytes({}),
  s=>delete s.proof.boot,s=>s.proof.boot=Buffer.concat([s.proof.boot,Buffer.from('\n')]),
  s=>s.grant.moduleTrial.boot=hash('third boot'),s=>s.grant.moduleTrial.running=hash('after drift')
 ]){
  const s=sample();mutate(s);assert.throws(()=>get(s));
 }
});
test('SSL exception requires exactly one known protected value and unchanged metadata, certificates and siblings',()=>{
 for(const name of original107Rows.filter(n=>n!=='raw'&&n!=='sslKeys')){
  const s=sample(true);
  s.observation.after.forEach(c=>c.rows[name]=hash('unrelated'));
  assert.throws(()=>get(seal(s)));
 }
 for(const mutate of [
  o=>[...o.before,...o.after].forEach(c=>c.protectedKeys=0),
  o=>[...o.before,...o.after].forEach(c=>c.protectedKeys=2),
  o=>o.after.forEach(c=>c.rows.sslKeys=o.before[0].rows.sslKeys),
  o=>o.after.forEach(c=>c.rows.sslKeyMetadata=c.rows.sslKeys),
  o=>o.before[0].rows.sslKeys=hash('unstable'),
  o=>o.after[0].ref.running=o.before[0].ref.running
 ]){
  const s=sample(true);mutate(s.observation);assert.throws(()=>get(seal(s)));
 }
});

test('probe parses synthetic full roots privately and enforces exact saved ASM before and after boot',()=>{
 const s=sample(),ref=s.observation.before[0].ref,original=s.grant.references[1].saved;
 const shell=levelBootProbe107(ref,original);
 assert.doesNotMatch(shell,/modify sys provision|commit_level|submit cli transaction(?! validate-only)|load sys config|save sys config|reboot/i);
 assert.ok(shell.includes('state nominal && ready_services && clean')&&shell.includes('need(pair(files)==stored and sum(count(d) for _,d in files)==1)'));
 assert.throws(()=>levelBootProbe107(ref,ref.saved));
 const bash=process.platform==='win32'?'C:/Program Files/Git/bin/bash.exe':'/bin/bash';
 if(existsSync(bash)){
  const syntax=spawnSync(bash,['--noprofile','--norc','-n'],{input:shell,windowsHide:true,encoding:'utf8'});
  assert.equal(syntax.status,0,syntax.stderr);
 }
 const parser=shell.split("/usr/bin/python -E -S -B -c '")[2].split("' 2>/dev/null")[0];
 const root='sys provision asm {\n    level nominal\n}\nsys file ssl-key Common/example.key {\n    passphrase $M$synthetic\n}\n';
 function run(input){
  const p=spawnSync(process.platform==='win32'?'python':'python3',['-E','-S','-B','-c',parser],
   {input,windowsHide:true,encoding:'utf8',timeout:8000});
  assert.ifError(p.error);
  assert.equal(p.stderr,'');
  assert.doesNotMatch(p.stdout,/synthetic|example|passphrase/);
  return p;
 }
 const good=run(root);
 assert.equal(good.status,0);
 const head='PTY 17.5.1.6 0.0.25 nominal Standalone '+[hash(root),hash('ltm'),hash('net')].join(' ')+'\n';
 const data=head+good.stdout+'CONFIRMED '+hash('gtm')+'\n';
 const parse=raw=>parseLevelBoot107({...ref,running:hash(root)},original,1,raw);
 const record=parse(data);
 assert.equal(record.protectedKeys,1);
 assert.equal(record.rows.raw,hash(root));
 assert.equal(record.gtm,hash('gtm'));
 for(const bad of [data+'extra\n',data.replace('\n1\n','\n2\n'),data.replace('PTY','BATCH'),
  data.replace('CONFIRMED','ERROR'),data.replace(hash(root),hash('tampered'))])assert.throws(()=>parse(bad));
 for(const bad of [root.replace('Common/','Other/'),root.replace('.key','.crt'),
  root.replace('$M$synthetic','plaintext'),root.replace('\n}\n','\n')])
  assert.notEqual(run(bad).status,0);
});

test('preboot receipt pin is separate, and a missing or changed boot file never reduces',async()=>{
 const url=new URL('report107-receipt.mjs?synthetic-preboot',import.meta.url).href;
 const source=hash('preboot').slice(0,40),code=hash('code');
 const hooks=registerHooks({load(id,ctx,next){
  const loaded=next(id,ctx);if(id!==url)return loaded;
  const pin='const prebootPin='+JSON.stringify([source,code,scope])+';';
  const tmp=loaded.source.toString().replace(/const prebootPin=\[[^\]]+\];/,pin);
  assert.ok(tmp.includes(pin));
  return {...loaded,source:tmp};
 }});
 const {verifyLevelLifecycleReceipt}=await import(url).finally(()=>hooks.deregister());
 const s=sample(true),g=s.grant,ref=g.moduleTrial;
 const proof={source,closure:bytes(g),before:{...ref},after:{...ref},asm:s.proof};
 const result={result:'OBSERVED',status:'RESTORED',version:'17.5.1.6',build:'0.0.25',modules:'asm,ltm',
  row:43,slot:2,scope,proposal:hash(change),inverse:hash(restore),module:'asm',before:'nominal',changed:'minimum',restored:'nominal',
  events:['PREVALIDATED','READY MINIMUM','REQUESTED_MINIMUM','MINIMUM_READY','INVERSE_VALIDATED','READY NOMINAL','REQUESTED_NOMINAL','RESTORED'],
  validatedAndDiscarded:3,postStateInverse:'CLEAN',promptActive:true,sameBoot:true,runningMatched:true,savedMatched:true,
  cleanup:true,disposableCopy:true,provisioningVerified:true,rollbackVerified:true,restartVerified:false,
  trafficVerified:false,productionApproved:false,deploymentEnabled:false};
 const started=g.issued+500;
 const records={
  [key+'-intent']:bytes({at:started,value:{side:'2',step,fixture:g.wizardFixture}}),
  ...Object.fromEntries(levelGuards.map((action,i)=>[key+'-guard-'+(i+1),bytes({at:started+(i+1)*60000,value:{action,fixture:scope}})])),
  [key+'-result']:bytes({at:started+250000,value:result})
 };
 const read=()=>verifyLevelLifecycleReceipt(bytes(g),'2',records,proof);
 const observed=read();
 assert.equal(observed.result.sameBoot,true);
 assert.equal(observed.result.restartVerified,false);
 for(const value of [g.asmBootProof,g.asmRequest,ref.saved,ref.running,ref.boot,ref.config,'sslKeys'])
  assert.ok(!JSON.stringify(observed).includes(value));
 proof.after.boot=s.observation.before[0].ref.boot;assert.throws(read);
 proof.after.boot=ref.boot;delete proof.asm.boot;assert.throws(read);
});
