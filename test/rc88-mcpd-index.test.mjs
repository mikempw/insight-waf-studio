import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {buildIndex,renderIndex} from '../scripts/rc88-mcpd-index.mjs';
import index,{lookupMcpd,candidatesMcpd} from '../public/rc88-mcpd-index.mjs';
import snapshot from '../public/qualification-data.mjs';
import {replayBase} from './rc30-coverage.mjs';
import {cases86} from './rc86-cases.mjs';

const hash=x=>createHash('sha256').update(x).digest('hex');
const query=([version,build,modules,proposalSha256,baselineSha256])=>
 ({version,build,modules,proposalSha256,baselineSha256});

test('the entire public index regenerates from pinned VE records and this exact strict worker',async()=>{
 const built=await buildIndex();
 assert.deepEqual(built,index);
 const file=readFileSync(new URL('../public/rc88-mcpd-index.mjs',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.ok(file===renderIndex(built));
 assert.equal(index.engine,snapshot.engine);
 assert.doesNotMatch(file,/@EPHEMERAL@|admin-dn|\/Common\/|\bpassword\b|192\.0\.2\.|cn=reader/i);
 assert.throws(()=>index.rows[0][9].push('extra'),TypeError);
 assert.throws(()=>index.rows[0][6]='ACCEPTED',TypeError);
});

test('all recorded dispositions stay distinct from the independent strict verdict and recovery flag',()=>{
 const counts={};
 let reviews=0,templates=0;
 for(const row of index.rows){
  const q=query(row),item=snapshot.rows[row[11]];
  assert.ok(!item.sources.every(s=>s[0]==='VCMP'));
  const display=candidatesMcpd(q).find(r=>r.modules===q.modules);
  assert.equal(display.exact,false);
  assert.equal(display.eligible,false);
  assert.equal(display.engine,index.engine);
  assert.equal(display.native,item.status);
  assert.equal(display.strict,item.verdict);
  assert.deepEqual(display.warnings,item.findings);
  assert.deepEqual(display.codes,[...new Set(item.sources.flatMap(s=>s[3].split(',').filter(Boolean)))]);
  counts[display.native]=(counts[display.native]??0)+1;
  const hit=lookupMcpd(q);
  if(display.native==='INCONCLUSIVE'){
   assert.equal(hit,null);
   assert.equal(display.decision,'INCONCLUSIVE');
   assert.equal(display.baselineSha256,null);
   assert.equal(display.strict,null);
   continue;
  }
  assert.equal(hit.rowIndex,display.rowIndex);
  assert.equal(hit.baselineSha256,hash(replayBase([q.version,q.build,q.modules,q.proposalSha256].join('/'))));
  assert.equal(hit.eligible,false);
  assert.equal(hit.rollback,item.rollback===1);
  if(hit.template){
   assert.equal(hit.decision,'TEMPLATE');
   assert.equal(hit.exact,false);
   templates++;
  }else if(hit.native.endsWith('_WARNING')){
   assert.equal(hit.decision,'WARNING');
   assert.equal(hit.exact,false);
  }else{
   assert.equal(hit.decision,hit.native==='ACCEPTED'?'ACCEPTED':'REJECTED');
   assert.equal(hit.exact,true);
  }
  if(hit.native==='ACCEPTED'&&hit.strict==='REVIEW'){
   assert.equal(hit.rollback,false);
   assert.ok(hit.warnings.length);
   reviews++;
  }
 }
 assert.deepEqual(counts,{ACCEPTED:1066,MCPD_REJECTED:259,SYNTAX_REJECTED:50,INPUT_REJECTED:28,
  APM_LOG_WARNING:4,MONITOR_WARNING:2,INCONCLUSIVE:1});
 assert.equal(reviews,73);
 assert.equal(templates,4);
});

test('exact hashes cannot be reused for changed bytes, another profile, an omitted marker or a different build',()=>{
 const {text}=cases86()[0],proposalSha256=hash(text);
 const row=index.rows.find(r=>r[3]===proposalSha256&&r[2]==='asm,ltm');
 const q=query(row);
 assert.equal(lookupMcpd(q).exact,true);
 for(const key of Object.keys(q)){
  const incomplete={...q};
  delete incomplete[key];
  assert.equal(lookupMcpd(incomplete),null);
 }
 for(const changed of [{version:'17.5.1.5'},{build:'0.0.26'},{modules:'ltm,asm'},{modules:['asm','ltm']},
  {baselineSha256:hash(replayBase('17.5.1.6/0.0.25/asm,ltm')+'\n')},
  {proposalSha256:hash(text+'\n')},{proposalSha256:proposalSha256.toUpperCase()}]){
  assert.equal(lookupMcpd({...q,...changed}),null);
 }
 assert.equal(lookupMcpd(null),null);
 assert.deepEqual(candidatesMcpd(undefined),[]);
 assert.deepEqual(candidatesMcpd({...q,build:'0.0.26'}),[]);
 // SSLO is not emitted by replayBase. Two distinct VE profiles can share
 // both hashes. Module identity must still come from the caller.
 const sslo=hash('sys provision sslo { level nominal }\n');
 const candidates=candidatesMcpd({...q,proposalSha256:sslo});
 const same=candidates.filter(r=>r.baselineSha256===q.baselineSha256);
 assert.equal(same.length,2);
 assert.ok(same.every(r=>!r.exact&&!r.eligible));
 assert.notEqual(lookupMcpd(same[0]).rowIndex,lookupMcpd(same[1]).rowIndex);
 assert.equal(lookupMcpd({...q,proposalSha256:sslo,modules:undefined}),null);
});
