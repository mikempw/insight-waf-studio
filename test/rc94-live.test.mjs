import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {validateRecoveryDecision} from '../lib/rc91-studio-policy.mjs';
import {recoveryCode,verifyRehearsal} from './rc94-live.mjs';
import {recoveryProgram} from './rc49-service.mjs';
import {isInspection} from './rc57-authority.mjs';

const hash=n=>n.toString(16).padStart(64,'0');
const binding={inventory:hash(500),journalDigest:hash(501),pair:[[hash(1),hash(11)],[hash(2),hash(12)]]};
const decision={schema:1,action:'REBASE_SANDBOX_ONLY',historicalRecoveryVerified:false,deploymentEnabled:false,
 service:'qa_origin/priority/5-15-5',code:recoveryCode(),issued:2000,expires:600000,binding,
 references:[1,2].map(n=>({name:'F5BIGIP'+n,modules:n===1?'asm,ltm':'apm,ltm',target:hash(n),
  running:hash(20+n),config:hash(30+n),point:hash(40+n),boot:hash(50+n),restoreBoot:hash(60+n),
  initialBoot:hash(70+n),saved:hash(80+n),initialSaved:hash(80+n),restoreSaved:hash(80+n),licensedRestore:true}))};

test('sandbox rebaseline requires both exact targets and distinct verified guest boots',()=>{
 assert.equal(isInspection('recover94'),false);
 const verify=(d,at=3000)=>validateRecoveryDecision(d,binding,at);
 assert.deepEqual(verify(decision),decision);
 for(const at of [1999,600000])assert.throws(()=>verify(decision,at));
 for(const patch of [{historicalRecoveryVerified:true},{deploymentEnabled:true},{code:'bad'},
   {binding:{}},{action:'release'},{service:'other'},{expires:1900000}])
  assert.throws(()=>verify({...decision,...patch}));
 for(const patch of [{restoreSaved:hash(4)},{restoreBoot:hash(51)},{licensedRestore:false},{point:hash(42)},
   {target:hash(2)},{name:'other'},{modules:'apm,ltm'}]){
  const d=structuredClone(decision);
  Object.assign(d.references[0],patch);
  assert.throws(()=>verify(d));
 }
});

test('the committed exercise checks its exact original running hash before setup',()=>{
 for(const r of decision.references){
  const script=recoveryProgram(r.modules,r.running);
  assert.ok(script.includes(r.running)&&script.indexOf(r.running)<script.indexOf('batch "${create[@]}" &&'));
  if(process.platform==='linux')assert.equal(spawnSync('/bin/bash',['-n'],{input:script}).status,0);
 }
 assert.throws(()=>recoveryProgram('other',hash(1)));
 assert.throws(()=>recoveryProgram('asm,ltm',';true'));
});

test('a partial service observation cannot establish recovery',()=>{
 const a=['AAAAAAAA','AAAAAAAA'],b=['BBBBBBBB','BBBBBBBB'];
 const r={result:'OBSERVED',version:'17.5.1.6',build:'0.0.25',modules:'asm,ltm',outcome:'REHEARSED',origins:['AB'],
  restored:true,productionApproved:false,deploymentEnabled:false,historicalRecoveryVerified:false,
  managementRestored:true,licensedRestore:true,rollbackVerified:true,serviceRecoveryVerified:true,
  validationOnly:false,started:1,finished:3000,samples:{BEFORE:a,CHANGED:b,REVERTED:a}};
 assert.equal(verifyRehearsal(r,0),r);
 assert.throws(()=>verifyRehearsal(r,1));
 for(const field of Object.keys(r).filter(k=>typeof r[k]==='boolean'))
  assert.throws(()=>verifyRehearsal({...r,[field]:!r[field]},0));
 for(const values of [b,['AAAAAAAA'],['????????','AAAAAAAA']])
  assert.throws(()=>verifyRehearsal({...r,samples:{...r.samples,REVERTED:values}},0));
});

import {readFileSync} from 'node:fs';
import {verifyClosure} from '../scripts/rc94-audit.mjs';
import {change,undo} from './rc49-service.mjs';
import {sha} from '../lib/rc88-saved-config.mjs';

test('original pair served A then B then A over HTTP, retaining convergence data',()=>{
 const bytes=readFileSync(new URL('rc94-ve-committed.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(sha(bytes),'a37fae8e197233c013c32ce8d7dbdb3b2125c9eef061177c9a99047b4685a17f');
 const {rows}=JSON.parse(bytes);
 assert.equal(rows.length,2);
 assert.ok(rows[0].finished<rows[1].started);
 for(const [i,row] of rows.entries()){
  verifyRehearsal(row,i);
  assert.equal(row.samples.BEFORE.length,5);
  assert.ok(row.samples.BEFORE.slice(0,3).every(s=>s.includes('B')&&s.includes('A')));
  assert.deepEqual(row.samples.CHANGED,Array(2).fill('BBBBBBBB'));
  assert.deepEqual(row.samples.REVERTED,Array(2).fill('AAAAAAAA'));
 }
});

test('a historical sandbox decision binds every stage, exact return and both results after expiry',()=>{
 const digest=x=>sha(JSON.stringify(x));
 const d=structuredClone(decision);
 const {rows}=JSON.parse(readFileSync(new URL('rc94-ve-committed.json',import.meta.url)));
 d.issued=rows[0].started-1000;
 d.expires=rows[1].finished+1000;
 const intent=digest(d);
 const history=rows.map((result,i)=>{
  const started=result.started;
  const records={intent:{intent,reference:d.references[i],started,change,undo,code:d.code}};
  for(const [n,phase] of ['START','BEFORE','CHANGED','REVERTED'].entries())
   records[phase]={intent,phase,at:started+n};
  records.done={intent,result};
  return records;
 });
 const closure={action:'RETIRE_UNVERIFIED_FOR_SANDBOX',intent,closed:d.expires-1,
  deploymentEnabled:false,historicalRecoveryVerified:false,evidence:digest(history),
  confirmed:digest(d.references.map(({running,saved,boot,config,point})=>({running,saved,boot,config,point})))};
 const audit=(c=closure,h=history)=>verifyClosure(d,c,h,binding,Date.now());
 assert.equal(audit().activeSandboxHolds,0);
 assert.equal(audit().historicalRecoveryVerified,false);
 for(const patch of [{confirmed:hash(0)},{historicalRecoveryVerified:true},{deploymentEnabled:true},
    {closed:rows[0].finished},{evidence:hash(0)}])assert.throws(()=>audit({...closure,...patch}));
 for(const edit of [h=>h.pop(),h=>h.reverse(),h=>delete h[0].CHANGED,h=>h[0].intent.undo=change,
   h=>h[1].BEFORE.at=1,h=>h[0].done.result.samples.REVERTED=['AAAAAAAA']]){
  const h=structuredClone(history);
  edit(h);
  assert.throws(()=>audit(closure,h));
  assert.throws(()=>audit({...closure,evidence:digest(h)},h));
 }
});
