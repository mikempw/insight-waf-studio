import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import fixtures from './rc87-inputs.json' with {type:'json'};
import {cases86} from './rc86-cases.mjs';
import {selectCases,parseCorpus} from './ve-corpus.mjs';
import {project87} from '../scripts/rc87-evidence.mjs';
import prior from './rc86-live.json' with {type:'json'};
import drift from './rc73-live.json' with {type:'json'};

// Match by exact original text, profile and release. An alternate provisioning
// can be informative but can never inherit restoration or authorization.
export function attach87(cases,inputs,live){
 const first={...prior,recordedAt:live.firstRun.recordedAt,transactionReceiptAt:live.firstRun.transactionReceiptAt};
 const reports=live.checks.map(({observedAt,rows},i)=>{
  const key=i?'rc87-apm':'rc87-asm';
  const lines=selectCases(key).map(r=>r.sha256+' 0 ACCEPTED').concat('UNCHANGED');
  const report={...parseCorpus(lines.join('\n'),key),rows,rollbackVerified:false,deploymentEnabled:false};
  return {before:drift,after:drift,report,recordedAt:observedAt};
 });
 assert.deepEqual(project87(first,reports,Date.parse(live.recordedAt)),live);
 const seen=new Map();
 const add=(profile,row)=>{
  assert.equal(row.exit,0);
  assert.equal(row.status,'ACCEPTED');
  const key=row.sha256??row.templateSha256;
  const list=seen.get(key)??[];
  assert.ok(!list.includes(profile));
  list.push(profile);
  seen.set(key,list);
 };
 for(const [index,input] of cases86().entries()){
  const row=first.review.rows[index];
  assert.equal(row.sha256,input.sha256);
  add('asm,ltm',row);
 }
 for(const suite of live.checks)for(const row of suite.rows)add(suite.profile,row);
 const count={rows:0,matching:0,templates:0,hardware:0};
 const updates=[];
 for(const [id,item] of cases){
  if(item.verdict!=='REVIEW'||item.status!=='ACCEPTED')continue;
  const change=inputs.get(id);
  const key=createHash('sha256').update(change).digest('hex');
  const profiles=seen.get(key);
  assert.ok(profiles?.length);
  assert.equal(item.version,live.version);
  assert.equal(item.build,live.build);
  assert.equal(id,[live.version,live.build,item.modules,key].join('/'));
  assert.equal(item.rollback,0);
  const matching=profiles.includes(item.modules);
  // The transport label groups identical text under its first fixture.
  // Resolve the actual historical reference separately for each profile.
  const fixture=fixtures.find(r=>r.sha256===key);
  let original;
  if(fixture){
   const entry=fixture.sources.find(s=>s.modules===item.modules);
   assert.ok(entry);
   original=entry.source+' #'+entry.index;
   assert.ok(item.sources.some(s=>s[1]===original));
  }else assert.equal(item.reviewAction,'alternative');
  const template=change.includes('@EPHEMERAL@');
  const hardware=item.reviewAction==='hardware';
  count.rows++;
  if(matching)count.matching++;
  if(template)count.templates++;
  if(hardware)count.hardware++;
  updates.push([item,{profiles,matching,template,hardware,...(original?{original}:{})}]);
 }
 assert.equal(count.rows,74);
 for(const [row,evidence] of updates)row.validation87=evidence;
 return count;
}
