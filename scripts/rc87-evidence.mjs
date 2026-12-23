// Project only fixed, validation-only observations. No operator or device identifiers.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync,lstatSync,realpathSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {collect86} from './rc86-evidence.mjs';
import {selectCases,parseCorpus} from '../test/ve-corpus.mjs';
import drift from '../test/rc73-live.json' with {type:'json'};
import reference from '../test/rc86-live.json' with {type:'json'};

const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
export function project87(first,reports,now){
 const {transactionReceiptAt,recordedAt}=first;
 const start=Date.parse(transactionReceiptAt);
 assert.deepEqual(first,{...reference,transactionReceiptAt,recordedAt});
 assert.equal(new Date(start).toISOString(),transactionReceiptAt);
 let last=Date.parse(recordedAt);
 assert.equal(new Date(last).toISOString(),recordedAt);
 assert.ok(last>=start&&now>=last&&now-start<=3600000);
 assert.equal(reports.length,2);
 const checks=reports.map((receipt,i)=>{
  const key=i?'rc87-apm':'rc87-asm';
  const rows=selectCases(key);
  const lines=rows.map(r=>r.sha256+' 0 ACCEPTED').concat('UNCHANGED');
  const expected={...parseCorpus(lines.join('\n'),key),rollbackVerified:false,deploymentEnabled:false};
  const time=Date.parse(receipt.recordedAt);
  assert.ok(time>last&&time<=now);
  last=time;
  assert.deepEqual(receipt,{before:drift,report:expected,after:drift,recordedAt:new Date(time).toISOString()});
  return {profile:expected.provisioned.join(','),observedAt:receipt.recordedAt,rows:expected.rows};
 });
 const declarations=first.merge.length+first.review.rows.length+checks.reduce((n,c)=>n+c.rows.length,0);
 return {recordedAt:new Date(last).toISOString(),version:first.version,build:first.build,
  validationOnly:true,batches:first.batches,negativeControls:first.negativeControls,declarations,
  rollbackVerified:false,deploymentEnabled:false,reentryAuthorized:false,historicalRecoveryVerified:false,
  unchanged:true,quarantines:drift.quarantines,firstRun:{recordedAt,transactionReceiptAt,sha256:hash(first)},checks};
}
export function collect87(root,now=Date.now()){
 const secure=st=>assert.ok(st.uid===process.getuid()&&!(st.mode&0o077));
 assert.ok(realpathSync(root)===root&&lstatSync(root).isDirectory());
 secure(lstatSync(root));
 const first=collect86([0,1,2,3].map(i=>join(root,'suite'+i)),now);
 const reports=[0,1].map(i=>{
  const path=join(root,'pass'+i+'.json');
  const st=lstatSync(path);
  secure(st);
  assert.ok(st.isFile()&&st.nlink===1&&st.size>0&&st.size<32768&&st.mtimeMs<=now);
  const raw=readFileSync(path,'utf8'),receipt=JSON.parse(raw);
  assert.equal(raw,JSON.stringify(receipt));
  assert.ok(Math.abs(Date.parse(receipt.recordedAt)-st.mtimeMs)<2000);
  return receipt;
 });
 return project87(first,reports,now);
}
if(import.meta.main){
 const result=collect87(process.argv[2]);
 const raw=JSON.stringify(result,null,2)+'\n';
 writeFileSync(new URL('../test/rc87-live.json',import.meta.url),raw,{flag:'wx'});
 console.log(createHash('sha256').update(raw).digest('hex'));
}
