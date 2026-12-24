import assert from 'node:assert/strict';
import test from 'node:test';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import data from '../public/qualification-data.mjs';
import {appendReview,rehearseLdap} from '../public/rc88-review.mjs';
import {attachPlatform} from './rc47-evidence.mjs';
import originals from './rc87-inputs.json' with {type:'json'};
import recovery from './rc46-recovery.json' with {type:'json'};
import filter from './rc46-filter.json' with {type:'json'};
import hidden from './rc46-hidden.json' with {type:'json'};
import access from './rc88-access-live.json' with {type:'json'};
import repeat from './rc88-repeat.json' with {type:'json'};

const reviews=data.rows.filter(r=>['platform','visibility','credentials'].includes(r.reviewAction));
const examples=reviews.filter(r=>r.recoveryControl?.example);
const key=(r,sha,modules=r.modules)=>[r.version,r.build,modules,sha].join('/');
const digest=value=>createHash('sha256').update(value).digest('hex');

test('26 exact VE originals retain independent readback, prior-value and credential holds',()=>{
 assert.equal(reviews.length,26);
 const settings=new Map(),counts={credentials:0,visibility:0,platform:0};
 const [asm,apm]=repeat.settings.listings;
 assert.deepEqual(apm,access.listing);
 assert.equal(asm.settings.analyticsStanza,'ABSENT');
 for(const row of reviews){
  counts[row.reviewAction]++;
  assert.deepEqual([row.version,row.build,row.status,row.verdict,row.rollback],
   ['17.5.1.6','0.0.25','ACCEPTED','REVIEW',0]);
  const fixtures=originals.filter(f=>f.sources.some(s=>s.modules===row.modules&&
   s.source+' #'+s.index===row.validation87.original));
  assert.equal(fixtures.length,1);
  const [{text,sha256}]=fixtures;
  assert.equal(digest(text),sha256);
  const id=key(row,sha256);
  const receipt=recovery.find(([k])=>k===id);
  if(row.reviewAction==='platform'){
   assert.equal(row.platformExample.change,text);
   assert.equal(row.platformExample.sha256,sha256);
   assert.deepEqual(receipt,[id,row.nativeRecovery.method,1]);
   settings.set(id,{...row,platformExercise:undefined});
   continue;
  }
  const family=row.hiddenNamespace??'apm aaa ldap';
  assert.deepEqual(row.readback88,{family,asm:asm.namespaces[family],apm:apm.namespaces[family]});
  if(row.hiddenNamespace){
   assert.ok(hidden.some(([k,kind])=>k===id&&kind===family));
   assert.equal(receipt,undefined);
   assert.equal(row.nativeRecovery,undefined);
   const control=row.recoveryControl;
   const other=key(row,sha256,control.modules);
   assert.notEqual(other,id);
   if(family==='apm url-filter')assert.deepEqual(filter,[[other,1]]);
   else assert.deepEqual(recovery.find(([k])=>k===other),[other,'live',row.checkpoint.prefixes]);
  }else assert.deepEqual(receipt,[id,'live',1]);
  if(row.validation87.template){
   assert.ok(text.includes('@EPHEMERAL@'));
   assert.equal(row.recoveryControl?.example,undefined);
   for(const starting of ['existing','absent']){
    const report=rehearseLdap(row,starting);
    assert.equal(report.synthetic,true);
    assert.equal(report.rollbackVerified,false);
    assert.equal(report.deploymentEnabled,false);
   }
  }else assert.equal(row.recoveryControl.example.change,text);
 }
 assert.deepEqual(counts,{visibility:17,credentials:2,platform:7});
 attachPlatform(settings);
 for(const row of reviews.filter(r=>r.platformExample)){
  const original=settings.get(key(row,row.platformExample.sha256));
  assert.deepEqual(row.platformExercise,original.platformExercise);
 }
});

function guide(row){
 const node=()=>({children:[],ownerDocument:{createElement:node},setAttribute(){},
  append(...nodes){this.children.push(...nodes)},
  text(){return [this.textContent,...this.children.map(c=>c.text())].join(' ')}});
 const detail=node();
 appendReview(detail,row,data.rows);
 return detail.text();
}

const worker={TextEncoder,TextDecoder,atob,postMessage:r=>worker.result=r};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),worker);
async function replay(base,change,undo){
 worker.result=null;
 await worker.onmessage({data:{mode:undo?9:1,strict:true,base,network:'',change,
  target:'17.5.1.6'+(undo?'\n'+undo:'')}});
 assert.equal(worker.result.native_verified,false);
 return worker.result;
}

test('replay each dependency prefix on a populated sandbox model and flag partial changes without rollback',async()=>{
 assert.equal(examples.length,16);
 const counts={restored:0,blocked:0};
 for(const row of examples){
  const {example,undo}=row.recoveryControl;
  const base=example.provisioned+'ltm node /Common/retained_rc88 { address 192.0.2.241 }\n';
  const lines=example.change.trimEnd().split('\n');
  const commands=undo.trimEnd().split('\n');
  for(let n=1;n<=lines.length;n++){
   const prefix=lines.slice(0,n);
   const change=prefix.join('\n')+'\n';
   const inverse=commands.filter(c=>prefix.some(line=>line.startsWith(c.slice(7)+' {'))).join('\n')+'\n';
   const blocked=n===1&&['apm profile access','gtm wideip a'].includes(row.hiddenNamespace);
   counts[blocked?'blocked':'restored']++;
   for(const supplied of [undefined,inverse]){
    const report=await replay(base,change,supplied);
    assert.equal(report.rollback_gate.verified,!blocked);
    if(blocked){
     assert.notEqual(report.status,'PASS');
     assert.equal(report.rollback_gate.status,'BLOCKED');
     assert.match(guide(row),/Partial change risk/);
    }else{
     assert.equal(report.status,'PASS');
     assert.equal(report.generated_rollback.script,inverse);
     assert.equal(report[supplied?'manual_rollback':'generated_rollback'].matches_baseline,true);
    }
   }
  }
  const damaged=await replay(base,example.change,undo+'delete ltm node /Common/retained_rc88\n');
  assert.equal(damaged.rollback_gate.verified,false);
  assert.notEqual(damaged.status,'PASS');
 }
 assert.deepEqual(counts,{restored:21,blocked:4});
});

test('dependency guidance requires a complete inverse and distinguishes validated batches from live restoration',()=>{
 const [filterBatch,profileBatch]=access.reports;
 assert.deepEqual(filterBatch.accepted,['url-filter/forward','url-filter/combined']);
 assert.deepEqual(profileBatch.rejected,[{label:'typed/combined',code:'01070295:3'},
  {label:'caption/combined',code:'01070295:3'}]);
 assert.equal(access.validationOnly,true);
 assert.equal(access.rollbackVerified,false);
 for(const row of examples){
  const text=guide(row);
  assert.match(text,/For comparison only/);
  if(row.hiddenNamespace==='apm profile access')assert.match(text,/separate transactions.*01070295/);
  if(row.hiddenNamespace==='gtm wideip a')assert.match(text,/empty A pool alone.*round-robin/);
  if(row.hiddenNamespace==='gtm link')assert.match(text,/Preserve shared datacenters/);
  if(row.hiddenNamespace==='apm url-filter')assert.match(text,/validated and discarded.*APM \+ ASM \+ LTM \+ SWG/);
  const commands=row.recoveryControl.undo.trimEnd().split('\n');
  const invalid=[commands.slice(1),[...commands,commands[0]],commands.with(0,'delete ltm node /Common/unrelated')];
  if(commands.length>1)invalid.push(commands.toReversed());
  for(const lines of invalid){
   const copy=structuredClone(row);
   copy.recoveryControl.undo=lines.join('\n')+'\n';
   assert.doesNotMatch(guide(copy),/For comparison only|Partial change risk/);
  }
 }
});
