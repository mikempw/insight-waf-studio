import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {dual,dualUndo} from './rc29-network.mjs';
import {httpVectors} from '../public/rc91-http-vectors.mjs';
import {httpIndex} from '../scripts/rc91-http-index.mjs';
import {trafficCoverage} from '../scripts/rc91-traffic-coverage.mjs';
import published from '../public/rc91-http-data.mjs';

const sha=s=>createHash('sha256').update(s).digest('hex');
const read=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');
const old=read('rc29-traffic.json'),source=read('rc91-ve-http.json');
const receipt=JSON.parse(source),original=JSON.parse(old);
const {index,module,binding}=httpIndex(source,old);
const vectors=httpVectors();

test('the RC.91 HTTP index reproduces the two receipt digests and all 80 decisions without authorizing traffic or live recovery',()=>{
 assert.deepEqual(index,published);
 assert.equal(module,read('../public/rc91-http-data.mjs'));
 assert.equal(binding,sha(JSON.stringify(published)));
 assert.equal(binding,trafficCoverage().binding.links[0].indexSha256);
 assert.equal(index.receiptDigest,sha(source));
 assert.equal(index.history.receiptDigest,sha(old));
 assert.equal(index.history.fixtureSha256,sha(JSON.stringify([dual,dualUndo])));
 assert.equal(index.vectorDigest,sha(JSON.stringify(vectors)));
 assert.equal(index.vectorDigest,'b21809a00fa27376c57449e62d8e762d7b4736c7566dd942e41b99c8e29c9d64');
 assert.equal(index.evidence,receipt.evidence);
 assert.equal(index.recordedAt,new Date(receipt.finished).toISOString());
 assert.equal(index.status,'HOLD');
 assert.deepEqual(index.profiles,['asm,ltm','apm,ltm']);
 assert.deepEqual([index.validationOnly,index.unchanged],[true,true]);
 for(const flag of ['baselineVerified','trafficVerified','nativeVerified','eligible','rollbackVerified',
  'deploymentEnabled','reentryAuthorized'])assert.equal(index[flag],false);
 assert.equal(Object.keys(index.rows).length,40);
 for(const [i,{id,commands}] of vectors.entries()){
  const [label,count,bucket,code,pair,alt,phase,sequence,detail]=index.rows[sha(commands.join('\n'))];
  assert.deepEqual([label,count,alt,sequence],[id,commands.length,null,id.toUpperCase()]);
  assert.equal(phase,commands.some(c=>c.startsWith('delete '))?'TRANSIENT':'FORWARD');
  assert.equal(pair.length,2);
  for(const [p,[category,diagnostic,reason]] of pair.entries()){
   const status={A:'ACCEPTED',R:'MCPD_REJECTED','?':reason?'UNCLASSIFIED':'INCONCLUSIVE'}[category];
   assert.deepEqual(receipt.reports[p][i],[id,status,diagnostic??reason]);
   assert.equal(diagnostic===null,category!=='R');
   if(reason)assert.equal(category,'?');
  }
  if(id==='omit-virtual'){
   assert.deepEqual(pair,[['R','01070061:3',null],['R','01070623:3',null]]);
   assert.deepEqual([bucket,code,detail],['R',null,null]);
  }else{
   assert.deepEqual(pair[0],pair[1]);
   assert.deepEqual([bucket,code,detail],pair[0]);
  }
 }
});

test('only the exact forward and combined arrays match the historical command fixture, with separate counters per profile',()=>{
 const h=index.history;
 assert.equal(h.forwardSha256,sha(dual.join('\n')));
 assert.equal(h.combinedSha256,sha([...dual,...dualUndo].join('\n')));
 assert.equal(h.undoSha256,sha(dualUndo.join('\n')));
 assert.ok(!Object.hasOwn(index.rows,h.undoSha256));
 const matches=vectors.filter(v=>[h.forwardSha256,h.combinedSha256].includes(sha(v.commands.join('\n'))));
 assert.deepEqual(matches,[{id:'forward',commands:dual},{id:'combined',commands:[...dual,...dualUndo]}]);
 assert.equal(h.runs.length,2);
 for(const [i,run] of h.runs.entries()){
  const {provisioned,baseline,outage,recovered,connectionsAtOutage,monitorDuringOutage}=original.runs[i];
  assert.deepEqual(run,{profile:provisioned.toSorted().join(','),baseline,outage,recovered,connectionsAtOutage,monitorDuringOutage});
  assert.equal(run.profile,index.profiles[i]);
 }
});

test('accept only normalized original evidence, rejecting renamed controls, reordered rows, altered counters and status edits',()=>{
 assert.deepEqual(httpIndex(source.replaceAll('\n','\r\n'),old.replaceAll('\n','\r\n')).index,index);
 for(const mutate of [
  x=>x.vectorDigest='0'.repeat(64),x=>x.reports[1][0][1]='INVALID',x=>x.profiles.reverse(),
  x=>x.reports[0].reverse(),x=>x.reports[0][0][0]='custom',x=>x.deploymentEnabled=true,
  x=>x.finished+=1,x=>x.rollbackVerified=true
 ]){
  const changed=structuredClone(receipt);
  mutate(changed);
  assert.notDeepEqual(changed,receipt);
  assert.throws(()=>httpIndex(JSON.stringify(changed,null,2)+'\n',old));
 }
 for(const mutate of [x=>x.fixtureSHA256='0'.repeat(64),x=>x.runs.reverse(),x=>x.runs[0].baseline[0]++,
  x=>x.runs[1].connectionsAtOutage--,x=>x.runs[0].outage[2]++,x=>x.deviceFailoverVerified=true]){
  const changed=structuredClone(original);
  mutate(changed);
  assert.throws(()=>httpIndex(source,JSON.stringify(changed,null,2)+'\n'));
 }
 assert.throws(()=>httpIndex(old,source));
});
