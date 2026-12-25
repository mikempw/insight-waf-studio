// Bind whole transactions to both MCPD reports. The merge catalogs supply
// candidate comparisons only. The submitted command receipt is authoritative.
import assert from 'node:assert/strict';
import {readFileSync,writeFileSync} from 'node:fs';
import {faststackScopes} from '../test/rc91-faststack-scopes.mjs';
import {checkFaststackReceipt} from '../test/rc91-protocol-trial.mjs';
import {hash,read,inspect} from '../test/rc91-transaction-replay.mjs';
import {faststackVectors} from '../public/rc91-faststack-vectors.mjs';
import {fastpathExamples,fastpathPair} from '../public/rc91-fastpath-examples.mjs';
import {fpcontrolExamples,fpcontrolPair} from '../public/rc91-fpcontrol-examples.mjs';
import {transportReviewPair} from '../public/rc91-transport-review.mjs';
import {labBase} from '../public/rc91-tmsh.mjs';

const pins={
 fporigin:"479af79e494d69d7c0a5c264da595a8cf5ac97b22e2464f2c3570823a2ac9cbe",
 fpterminating:"0935c2fe4c176cb3f5c99bb113d0565053b5530a17a97479d17ad6ea329231d5",
 fpbridge:"a0e584c471cc2c6bb2e3497c8f216c2dcf755af774798d3dc913d06862fabe39",
 fpclear:"5f03d4d428dc8b9ef84a1787d3910e307f2711e18d379211536dbf66b9306c93",
};
const planHash='c7efeca0b3abf85359b1a20d0c9adbf2b52da20ac23d6e0d8c05c05410e1bbc1';
const fixed={version:'17.5.1.6',build:'0.0.25',profiles:['asm,ltm','apm,ltm']};
function candidate(row,catalog,traffic){
 const {key,source}=row;
 const example=catalog.find(r=>r.id===key);
 assert.ok(example);
 const pair=traffic?transportReviewPair(example.text):
  (source==='fastpath'?fastpathPair:fpcontrolPair)(example.text);
 assert.ok(pair&&pair[0]&&pair[1]!==example.text,key);
 const other=catalog.find(r=>r.text===pair[1]);
 assert.equal(other.group,example.group);
 return [other.id,pair[0]];
}

export async function faststackIndex(){
 const frozen=read('test/rc91-faststack-plan.json');
 assert.equal(hash(frozen),planHash);
 const {baseline,rows:plan}=JSON.parse(frozen);
 assert.equal(baseline,hash(labBase));
 const vectors=faststackVectors(),rows={};
 assert.equal(vectors.length,plan.length);
 const expected=new Map(vectors.map(({id,commands},i)=>{
  const digest=hash(commands.join('\n'));
  assert.deepEqual([plan[i].id,plan[i].proposal],[id,digest]);
  return [id,digest];
 }));
 const evidence=new Set();
 for(const scope of faststackScopes){
  const raw=readFileSync('test/rc91-ve-'+scope+'.json','utf8').replaceAll('\r\n','\n');
  assert.equal(hash(raw),pins[scope]);
  const r=checkFaststackReceipt(scope,JSON.parse(raw));
  assert.ok(!evidence.has(r.evidence)&&r.unchanged&&r.validationOnly&&!r.deploymentEnabled);
  evidence.add(r.evidence);
  assert.deepEqual(r.reports[0],r.reports[1]);
  const part=vectors.filter(v=>'fp'+v.group===scope);
  for(const [i,[id,status,code]] of r.reports[0].entries()){
   assert.equal(id,part[i].id);
   const key=expected.get(id);
   const tx=await inspect(labBase,part[i].commands.join('\n'));
   assert.equal(tx.change_report.sha256.proposal,key);
   assert.equal(tx.change_report.sha256.baseline,baseline);
   if(status==='ACCEPTED')assert.ok(['PASS','REVIEW'].includes(tx.status),id);
   else assert.equal(tx.status,'FAIL',id);
   assert.equal(tx.rollback_gate.verified,tx.status==='PASS',id);
   assert.ok(!rows[key]);
   rows[key]=[id,status,code,r.finished,tx.status,null];
  }
 }
 assert.equal(Object.keys(rows).length,164);
 const catalogs={fastpath:fastpathExamples(),fpcontrol:fpcontrolExamples()};
 for(const vector of vectors){
  const {id,source,group}=vector,original=rows[expected.get(id)];
  if(original[4]==='PASS')continue;
  const [key,advice]=candidate(vector,catalogs[source],original[1]==='ACCEPTED');
  const other=vectors.find(v=>v.source===source&&v.group===group&&v.key===key);
  assert.ok(other&&other.id!==id);
  const digest=expected.get(other.id),target=rows[digest];
  assert.deepEqual([target[1],target[4]],['ACCEPTED','PASS'],id);
  original[5]=[digest,advice];
 }
 return {...fixed,baseline,rows};
}

if(import.meta.main){
 const data=JSON.stringify(await faststackIndex());
 const code='// Generated from four paired transaction receipts.\nexport default '+data+';\n';
 const file='public/rc91-faststack-data.mjs';
 if(process.argv.includes('--write'))writeFileSync(file,code);
 else assert.equal(read(file),code);
 console.log(hash(data));
}
