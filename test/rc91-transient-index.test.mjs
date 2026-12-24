import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {transientVectors} from './rc91-transient-trial.mjs';
import {transientIndex} from '../scripts/rc91-transient-index.mjs';

const sha=value=>createHash('sha256').update(value).digest('hex');
const vectors=transientVectors();
const serialize=value=>JSON.stringify(value,null,2)+'\n';

// Synthetic trial data exercises every reporting path, including a profile
// mismatch and an ambiguous diagnostic. It is never written to any file.
function fixture(){
 const profile=()=>vectors.map(({id},i)=>[id,...(i%2?['MCPD_REJECTED','01020036:3']:['ACCEPTED',null])]);
 const reports=[profile(),profile()];
 reports[0][3][2]='01020037:3';
 reports[1][5]=[vectors[5].id,'ACCEPTED',null];
 reports[0][6]=[vectors[6].id,'INCONCLUSIVE',null];
 for(const rows of reports)rows[7]=[vectors[7].id,'INCONCLUSIVE',null];
 return {result:'OBSERVED',purpose:'transient-discard',status:'HOLD',version:'17.5.1.6',build:'0.0.25',
  vectorDigest:sha(JSON.stringify(vectors)),perProfile:20,validationOnly:true,unchanged:true,quarantines:2,
  rollbackVerified:false,serviceRecoveryVerified:false,historicalRecoveryVerified:false,exclusiveWriterProven:false,
  reentryAuthorized:false,deploymentEnabled:false,profiles:['asm,ltm','apm,ltm'],started:1,finished:2,
  evidence:'e'.repeat(64),reports};
}

test('publication binds both observations to the exact complete command transcript',async()=>{
 const receipt=fixture(),source=serialize(receipt);
 const {module,index,binding}=transientIndex(source,sha(source));
 assert.equal(transientIndex(source.replaceAll('\n','\r\n'),sha(source)).module,module);
 assert.equal(binding,sha(JSON.stringify(index)));
 assert.equal(index.receiptDigest,sha(source));
 assert.equal(index.evidence,receipt.evidence);
 assert.equal(index.vectorDigest,receipt.vectorDigest);
 assert.deepEqual(index.profiles,receipt.profiles);
 assert.equal(index.started,receipt.started);
 assert.equal(index.finished,receipt.finished);
 assert.equal(Date.parse(index.recordedAt),receipt.finished);
 assert.equal(index.status,'HOLD');
 for(const key of ['nativeVerified','eligible','deploymentEnabled','rollbackVerified','reentryAuthorized'])
  assert.equal(index[key],false);
 assert.equal(Object.keys(index.rows).length,20);
 assert.doesNotMatch(module,/\/Common\/|create ltm|delete net|192\.0\.2\.|password|credential|ssh/i);
 const published=await import('data:text/javascript;base64,'+Buffer.from(module).toString('base64'));
 assert.deepEqual(published.default,index);
 for(const [i,{commands,id}] of vectors.entries()){
  const text=commands.join('\n');
  const [label,count,bucket,code,observations]=index.rows[sha(text)];
  assert.equal(label,id);
  assert.equal(count,commands.length);
  assert.equal(bucket,[3,5,6,7].includes(i)?'?':i%2?'R':'A');
  assert.equal(code,bucket==='R'?'01020036:3':null);
  for(const [j,[status,nativeCode]] of observations.entries()){
   const result=receipt.reports[j][i];
   assert.equal(status,{ACCEPTED:'A',MCPD_REJECTED:'R',INCONCLUSIVE:'?'}[result[1]]);
   assert.equal(nativeCode,result[2]);
  }
  for(const altered of [text+' ',text+'\n# changed',text.replaceAll('/Common/','/Other/')])
   assert.ok(!Object.hasOwn(index.rows,sha(altered)));
 }
});

test('substituted receipts, malformed rows and new capabilities cannot be published',()=>{
 const pin=sha(serialize(fixture()));
 for(const mutate of [
  x=>x.reports[1].reverse(),x=>x.profiles.reverse(),x=>x.reports.pop(),x=>x.reports[0].pop(),
  x=>x.vectorDigest='a'.repeat(64),x=>x.finished=x.started,x=>x.started=0,x=>x.finished=Date.now()+60000,
  x=>x.version='other',x=>x.build='unknown',x=>x.reports[0][1][2]='01020036:4',
  x=>x.reports[1][0][2]='private diagnostic',x=>x.reports[0][0][1]='VERIFIED',
  x=>x.rollbackVerified=true,x=>x.deploymentEnabled=true,x=>x.extra=true,x=>x.unchanged=false
 ]){
  const altered=fixture();mutate(altered);
  const source=serialize(altered);
  assert.throws(()=>transientIndex(source,pin));
  assert.throws(()=>transientIndex(source,sha(source)));
 }
 const changed=fixture();
 changed.reports[0][0]=[vectors[0].id,'MCPD_REJECTED','01020036:3'];
 assert.throws(()=>transientIndex(serialize(changed),pin));
 assert.throws(()=>transientIndex(serialize(fixture())));
});

test('CLI refuses force, alternate sources, targets and a bad review pin',()=>{
 for(const args of [['--force'],['--check','other.json'],['--write','0'.repeat(64),'custom.mjs']]){
  const result=spawnSync(process.execPath,['scripts/rc91-transient-index.mjs',...args],{encoding:'utf8',timeout:5000});
  assert.equal(result.status,1);
  assert.equal(result.stdout,'');
  assert.match(result.stderr,/^Transient index unavailable\./);
 }
});

// Load the unmodified lookup logic with an isolated in-memory digest and data
// module. Never overwrite the installation, live receipt, or published pin.
async function browserLookup(index,binding){
 const url=new URL('../public/rc91-tmsh.mjs',import.meta.url);
 const module=text=>'data:text/javascript;base64,'+Buffer.from(text).toString('base64');
 const source=readFileSync(url,'utf8')
  .replace(/from '(\.\/[^']+)'/g,(_m,path)=>'from '+JSON.stringify(new URL(path,url).href))
  .replace(/const transientBinding='[^']+';/,'const transientBinding='+JSON.stringify(binding)+';')
  .replace("'./rc91-transient-data.mjs'",JSON.stringify(module('export default '+JSON.stringify(index)+';')));
 return (await import(module(source))).pairedTransient;
}

test('lookup reports exact forward and cleanup outcomes, preserving ambiguous diagnostics and all holds',async()=>{
 const text=serialize(fixture()),{index,binding}=transientIndex(text,sha(text));
 const match=await browserLookup(index,binding);
 for(const [i,{id,commands}] of vectors.entries()){
  const batch=commands.join('\n');
  const r=await match(batch);
  assert.equal(r.id,id);
  assert.equal(r.count,commands.length);
  assert.deepEqual(await match(commands.join('\r\n')+'\r\n'),r);
  for(const other of [batch+' ',batch+'\n\n',batch.replaceAll('/Common/','/Other/'),batch+'\nquit',null])
   assert.equal(await match(other),null);
  assert.ok(Object.isFrozen(r)&&Object.isFrozen(r.observations)&&r.observations.every(Object.isFrozen));
  const expected=[3,5].includes(i)?'PROFILE_DISAGREEMENT':[6,7].includes(i)?'INCONCLUSIVE':
   i%2?'MCPD_REJECTED':'ACCEPTED';
  assert.equal(r.outcome,expected);
  assert.equal(r.bucket,[3,5,6,7].includes(i)?'?':i%2?'R':'A');
  assert.equal(r.code,r.bucket==='R'?'01020036:3':null);
  assert.deepEqual(r.observations.map(o=>o.profile),index.profiles);
  assert.equal(r.status,'HOLD');
  for(const key of ['eligible','deploymentEnabled','nativeVerified','rollbackVerified','reentryAuthorized'])
   assert.equal(r[key],false);
 }
});

test('lookup refuses unbound values and contradictory records even when repackaged',async()=>{
 const text=serialize(fixture()),{index,binding}=transientIndex(text,sha(text));
 const batch=vectors[0].commands.join('\n');
 for(const pin of ['unpublished','0'.repeat(64)])
  assert.equal(await (await browserLookup(index,pin))(batch),null);
 for(const edit of [
  x=>x.rows[sha(batch)][4][1]=['R','01020036:3'],x=>x.rows[sha(batch)][1]++,
  x=>x.profiles.reverse(),x=>x.unchanged=false,x=>x.eligible=true,x=>x.finished=x.started,
  x=>x.version='17.5.1.7',x=>x.reentryAuthorized=true
 ]){
  const other=structuredClone(index);edit(other);
  for(const pin of [binding,sha(JSON.stringify(other))])
   assert.equal(await (await browserLookup(other,pin))(batch),null);
 }
});
