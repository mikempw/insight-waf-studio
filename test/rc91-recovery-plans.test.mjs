import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdirSync,mkdtempSync,rmSync,writeFileSync,linkSync,chmodSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {randomUUID} from 'node:crypto';
import {composePair,planFile,planSummary} from '../lib/rc91-recovery-plans.mjs';
import {sha} from '../lib/rc88-saved-config.mjs';
import {readinessScope} from '../lib/rc47-readiness.mjs';
import {pairedSummary} from '../lib/controller-summary.mjs';

const targets=['asm,ltm','apm,ltm'].map((modules,i)=>({modules,host:'192.0.2.'+(i+1)}));
const binding={inventory:sha('inventory'),journalDigest:sha('history'),
 pair:targets.map(t=>[sha(t.host),sha(t.modules)]).reverse()};
const baseline={at:110,evidence:sha('comparison'),state:sha('observed')};
const id=randomUUID(),streams=[sha('first disk'),sha('second disk')];
const manifest=JSON.stringify({id,inventory:binding.inventory,history:binding.journalDigest,
 files:streams.map(encrypted=>({encrypted}))});
const archive={id,pin:sha(manifest),streams};
const pair=()=>composePair(binding,targets,baseline,archive,120);

test('drafts match the actual target, not journal sort order, and cannot authorize dispatch',()=>{
 const drafts=pair();
 assert.deepEqual(drafts.plans.map(p=>p.historicalScope),[binding.pair[1][1],binding.pair[0][1]]);
 assert.deepEqual(drafts.plans.map(p=>p.disk.encrypted),streams);
 assert.notEqual(drafts.plans[0].planId,drafts.plans[1].planId);
 for(const p of drafts.plans){
  assert.equal(p.status,'DRAFT');
  assert.equal(p.before,p.restore);
  assert.equal(p.independentApproval,false);
  assert.equal(p.exclusiveWriterProven,false);
  assert.equal(p.rollbackVerified,false);
  assert.equal(p.deploymentEnabled,false);
  assert.equal(readinessScope(p),null);
  assert.ok(!JSON.stringify(p).includes('192.0.2.'));
 }
});
test('a missing, swapped or aliased target cannot reuse an existing draft',()=>{
 for(const bad of [[targets[0]],targets.slice().reverse(),[targets[0],{...targets[1],host:targets[0].host}],
  [targets[0],{...targets[1],host:'192.0.2.9'}]])assert.throws(()=>composePair(binding,bad,baseline,archive,120));
 assert.throws(()=>composePair(binding,targets,baseline,{...archive,streams:[streams[0],streams[0]]},120));
 assert.throws(()=>composePair(binding,targets,baseline,archive,109));
});
test('controller exposes only the count and preparation date, never approval or identity',()=>{
 const fields={at:150,pending:2,dispositions:0,quarantined:2,busy:false};
 for(const extra of [{drafts:1,preparedAt:120},{drafts:2,preparedAt:151},{drafts:2}]){
  assert.deepEqual(pairedSummary({...fields,...extra},150),fields);
 }
 const info={drafts:2,preparedAt:120};
 assert.deepEqual(pairedSummary({...fields,...info,plans:pair(),deploymentEnabled:true},150),{...fields,...info});
});
test('local view rejects partial plans, changed archive, target drift and unsafe files',{skip:process.platform!=='linux'},t=>{
 const root=mkdtempSync(join(tmpdir(),'studio-rc91-'));
 t.after(()=>rmSync(root,{recursive:true,force:true}));
 const folder=join(root,'archive-'+id);
 mkdirSync(folder,{mode:0o700});
 const path=join(root,planFile),file=join(folder,'manifest.json');
 const save=x=>writeFileSync(path,JSON.stringify(x),{mode:0o600});
 const check=()=>planSummary(root,binding,targets,150);
 writeFileSync(file,manifest,{mode:0o600});
 assert.throws(check);
 save(pair());
 assert.deepEqual(check(),{drafts:2,preparedAt:120});
 assert.throws(()=>planSummary(root,{...binding,journalDigest:sha('other')},targets));
 for(const mutate of [p=>p.plans.pop(),p=>p.plans.reverse(),p=>p.plans[0].restore=7,
  p=>p.plans[1].independentApproval=true,p=>p.deploymentEnabled=true,p=>p.archive.streams.reverse()]){
  const r=pair();
  mutate(r);save(r);
  assert.throws(check);
 }
 save(pair());
 assert.deepEqual(check(),{drafts:2,preparedAt:120});
 writeFileSync(file,manifest+' ');
 assert.throws(check);
 writeFileSync(file,manifest);
 chmodSync(path,0o644);
 assert.throws(check);
 chmodSync(path,0o600);
 linkSync(path,path+'.link');
 assert.throws(check);
});
