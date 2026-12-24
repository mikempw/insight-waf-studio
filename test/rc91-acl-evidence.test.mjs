import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {aclIndex} from '../scripts/rc91-acl-index.mjs';
import {replayAcl} from '../scripts/rc91-acl-replay.mjs';
import {aclVectors,aclControlVectors} from '../public/rc91-acl-vectors.mjs';
import {pairedAcl} from '../public/rc91-acl.mjs';
import {labBase,pairedLtm,pairedOrder,pairedProtocol,pairedTransient} from '../public/rc91-tmsh.mjs';
import {checkAclReceipt} from './rc91-protocol-trial.mjs';
import data from '../public/rc91-acl-data.mjs';

const read=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');
const sha=text=>createHash('sha256').update(text).digest('hex');
const vectors=[...aclVectors(),...aclControlVectors()];
const byId=new Map(vectors.map(({id,commands})=>[id,commands.join('\n')]));
const source=read('./rc91-ve-acl.json');
const receipt=checkAclReceipt(JSON.parse(source));

test('the RC.29 nominal AFM discard matches one transcript but cannot replace the paired trial',()=>{
 const raw=read('./rc29-afm.json');
 assert.equal(sha(raw),'2c6f72673128206f858ab9013e88b96cdc73acbf1ed3536d9afec2f39196b887');
 const earlier=JSON.parse(raw);
 assert.equal(earlier.commands.join('\n'),byId.get('list-forward'));
 assert.equal(earlier.discarded,true);
 assert.equal(earlier.proposalVerified,false);
 assert.throws(()=>aclIndex(raw));
 assert.throws(()=>checkAclReceipt(earlier));
 assert.deepEqual(receipt.profiles,['asm,ltm','apm,ltm']);
});

test('the frozen AFM plan preserves all 28 originally unknown transactions and eleven unverified inverses',()=>{
 const plan=read('./rc91-acl-plan.json');
 assert.equal(sha(plan),'caec9a1c20c4726442047e3250b893c388dfd32c1e310e02a9545127374c7a0a');
 const {baseline,rows}=JSON.parse(plan);
 assert.equal(baseline,sha(labBase));
 assert.equal(rows.length,28);
 assert.equal(rows.filter(row=>row.inverse).length,11);
 for(const [i,{id,commands}] of aclVectors().entries()){
  const {proposal,status,prediction,findings,inverse}=rows[i];
  assert.equal(id,rows[i].id);
  assert.equal(proposal,sha(byId.get(id)));
  assert.equal(status,'FAIL');
  assert.equal(prediction,'UNKNOWN');
  assert.deepEqual(findings,['TRANSACTION']);
  assert.deepEqual(inverse,commands.some(c=>c.startsWith('delete '))?{verified:false,status:'FAIL'}:undefined);
 }
});

test('twelve separately frozen controls isolate the address list, rule list, policy, and listener',()=>{
 const source=read('./rc91-acl-control-plan.json');
 assert.equal(sha(source),'7efd0450f1ba9e5d4509cb6d9e47a64c2b5b36e6c81b68f513dbd2950edd8b50');
 const plan=JSON.parse(source);
 assert.equal(plan.baseline,sha(labBase));
 assert.equal(plan.rows.length,12);
 assert.equal(byId.size,40);
 assert.equal(new Set(byId.values()).size,40);
 for(const [i,{id,commands}] of aclControlVectors().entries()){
  const {proposal,status,prediction,findings,inverse}=plan.rows[i];
  assert.equal(id,plan.rows[i].id);
  assert.equal(proposal,sha(byId.get(id)));
  assert.equal(status,id.startsWith('absent-')?'REVIEW':'FAIL');
  assert.deepEqual(findings,status==='REVIEW'?['AFM_POLICY_REFERENCE','ROLLBACK_REQUIRED']:['TRANSACTION']);
  assert.equal(prediction,'UNKNOWN');
  assert.equal(inverse,undefined);
  assert.ok(commands.every(c=>c.startsWith('create ')));
 }
 for(const kind of ['enforced','staged']){
  const listener=byId.get('absent-'+kind);
  assert.equal(byId.get('literal-'+kind),byId.get('literal-linked')+'\n'+listener);
  assert.equal(byId.get('direct-'+kind),byId.get('literal-policy')+'\n'+listener);
  assert.equal(byId.get(kind+'-forward'),byId.get('policy-forward')+'\n'+listener);
 }
});

test('the published AFM index binds the paired receipt, diagnostics, vectors and holds',async()=>{
 const {module,index,binding}=aclIndex(source);
 assert.equal(module,read('../public/rc91-acl-data.mjs'));
 assert.deepEqual(index,data);
 assert.equal(sha(JSON.stringify(data)),binding);
 assert.equal(index.vectorDigest,sha(JSON.stringify(vectors)));
 assert.equal(index.receiptDigest,sha(source));
 assert.equal(index.evidence,receipt.evidence);
 assert.equal(aclIndex(source.replaceAll('\n','\r\n')).module,module);
 assert.equal(Object.keys(index.rows).length,40);
 assert.throws(()=>aclIndex(read('./rc91-ve-acl-initial.json')));
 assert.throws(()=>aclIndex(source.replace(/ACCEPTED|MCPD_REJECTED|UNCLASSIFIED/,'INCONCLUSIVE')));
 assert.throws(()=>aclIndex(source.replace('HOLD','PASS')));
 assert.throws(()=>aclIndex(source.replace('asm,ltm','afm,ltm')));
 const command=byId.get('enforced-missing-policy');
 const row=data.rows[sha(command)];
 for(const [object,key,mutation] of [
  [data,'rollbackVerified',true],[data,'eligible',true],[data,'deploymentEnabled',true],
  [row,5,'staged-forward'],[row,6,'TRANSIENT'],[row[4][1],0,'A'],[row[4][0],1,'01ffffff:3'],
  [row[4][1],2,'2:SYNTAX_RULE'],[row,8,'1:ERROR']
 ]){
  const original=object[key];
  assert.notEqual(original,mutation);
  try{
   object[key]=mutation;
   assert.equal(await pairedAcl(command),null);
  }finally{object[key]=original}
 }
 assert.equal((await pairedAcl(command)).id,'enforced-missing-policy');
});

test('only exact batches inherit the matching pair, never a live, traffic, or rollback verdict',async()=>{
 for(const [i,{id,commands}] of vectors.entries()){
  const text=byId.get(id);
  const record=await pairedAcl(text);
  assert.equal(record.id,id);
  assert.equal(record.count,commands.length);
  assert.equal(record.acl,true);
  assert.equal(record.transient,commands.some(c=>c.startsWith('delete ')));
  assert.equal(record.phase,record.transient?'TRANSIENT':'FORWARD');
  if(!record.transient)assert.equal(record.sequence,'FORWARD');
  assert.equal(record.bucket,'?');
  assert.equal(record.code,null);
  assert.equal(record.alternative,null);
  assert.equal(record.alternativeId,null);
  assert.equal(record.status,'HOLD');
  assert.equal(record.unchanged,true);
  assert.equal(record.validationOnly,true);
  assert.equal(record.recordedAt,new Date(receipt.finished).toISOString());
  for(const key of ['started','finished','version','build'])assert.equal(record[key],receipt[key]);
  for(const key of ['nativeVerified','eligible','rollbackVerified','trafficVerified','deploymentEnabled','reentryAuthorized'])
   assert.equal(record[key],false);
  assert.ok(Object.isFrozen(record)&&Object.isFrozen(record.observations)&&record.observations.every(Object.isFrozen));
  for(const [p,rows] of receipt.reports.entries()){
   const [label,outcome,diagnostic]=rows[i];
   const bucket={ACCEPTED:'A',MCPD_REJECTED:'R',UNCLASSIFIED:'?'}[outcome];
   const code=bucket==='R'?diagnostic:null;
   const detail=bucket==='?'?diagnostic:null;
   assert.equal(label,id);
   const position=detail?Number(detail.split(':')[0]):null;
   const reason=detail?detail.split(':')[1]:null;
   const syntaxRefused=/^[1-9][0-9]*:SYNTAX/.test(detail);
   assert.deepEqual(record.observations[p],{profile:receipt.profiles[p],bucket,code,outcome,detail,position,reason,syntaxRefused});
  }
  assert.deepEqual(await pairedAcl(commands.join('\r\n')+'\r\n'),record);
  for(const other of [pairedLtm,pairedOrder,pairedProtocol,pairedTransient])assert.equal(await other(text),null);
  for(const edit of [text+' ',text+'\n\n',text.replaceAll('/qa_','/other_'),text.replace(/192\.0\.2\.(17|81)/,'192.0.2.18'),
   'create cli transaction\n'+text,text+'\nsubmit cli transaction',text+'\n'+commands[0]])
   if(edit!==text)assert.equal(await pairedAcl(edit),null,id);
 }
 for(const invalid of [undefined,null,[],{},0,'','x'.repeat(32769)])assert.equal(await pairedAcl(invalid),null);
 // This permutation is itself measured. Never copy the original receipt.
 const reordered=byId.get('list-forward').split('\n').reverse().join('\n');
 assert.equal((await pairedAcl(reordered)).id,'list-late');
});

test('a single acceptance, staging errors and TMSH syntax refusals remain distinct across profiles',async()=>{
 const counts=[{},{}];
 for(const {id} of vectors){
  const record=await pairedAcl(byId.get(id));
  const absent=id.startsWith('absent-');
  assert.equal(record.profileDisagreement,!absent);
  assert.equal(record.outcome,absent?'UNCLASSIFIED':'PROFILE_DISAGREEMENT');
  assert.equal(record.detail,absent?'3:SYNTAX_POLICY':null);
  assert.equal(record.position,absent?3:null);
  assert.equal(record.reason,absent?'SYNTAX_POLICY':null);
  assert.equal(record.syntaxRefused,absent);
  for(const [i,obs] of record.observations.entries()){
   const k=obs.detail??obs.outcome;
   counts[i][k]=(counts[i][k]??0)+1;
   assert.equal(obs.code,null);
   if(obs.bucket==='A'){
    assert.equal(id,'isolated-address');
    assert.equal(obs.profile,'asm,ltm');
    assert.equal(record.observations[1].detail,'1:ERROR');
   }else{
    assert.equal(obs.outcome,'UNCLASSIFIED');
    assert.ok(obs.position>0&&obs.position<=record.count);
    assert.equal(obs.syntaxRefused,obs.reason!=='ERROR');
   }
  }
 }
 assert.deepEqual(counts,[
  {'2:SYNTAX_RULE':27,'1:SYNTAX_RULE':7,ACCEPTED:1,'1:SYNTAX_POLICY':3,'3:SYNTAX_POLICY':2},
  {'1:ERROR':38,'3:SYNTAX_POLICY':2}
 ]);
});

test('a batch with deletes cannot establish separate rollback or transfer its outcome to the forward commands',async()=>{
 const counts={};
 for(const {id,commands} of vectors){
  const cut=commands.findIndex(c=>c.startsWith('delete '));
  if(cut<0)continue;
  const group=id.split('-')[0];
  const forward=commands.slice(0,cut).join('\n');
  assert.equal(forward,byId.get(group+'-forward'));
  const prior=await pairedAcl(forward);
  assert.equal(prior.phase,'FORWARD');
  assert.equal(prior.rollbackVerified,false);
  const current=await pairedAcl(byId.get(id));
  assert.equal(current.phase,'TRANSIENT');
  const expected=id.endsWith('-canonical')?'CANONICAL':id.endsWith('-residual')?'RESIDUAL':'PREMATURE';
  assert.equal(current.sequence,expected);
  counts[expected]=(counts[expected]??0)+1;
  const canonical=group+'-canonical';
  const original=byId.get(canonical);
  const other=await pairedAcl(original);
  assert.equal(other.rollbackVerified,false);
  assert.equal(other.alternative,null);
  const undo=original.split('\n').slice(cut);
  assert.equal(await pairedAcl(undo.join('\n')),null);
  const deletes=commands.slice(cut);
  if(expected==='CANONICAL'){
   assert.equal(current.alternativeId,null);
   assert.equal(current.alternative,null);
   assert.deepEqual(deletes,undo);
  }else{
   assert.equal(current.alternativeId,null);
   assert.equal(current.alternative,null);
   if(expected==='RESIDUAL'){
    assert.deepEqual([...deletes,'delete security firewall address-list /Common/qa_addr'],undo);
   }else{
    assert.notDeepEqual(deletes,undo);
    assert.deepEqual(deletes.toSorted(),undo.toSorted());
   }
  }
 }
 assert.deepEqual(counts,{CANONICAL:4,PREMATURE:5,RESIDUAL:2});
});

test('AFM replay keeps the synthetic nominal inventory separate from both observed profiles',async()=>{
 const audit=await replayAcl();
 assert.equal(audit.results.length,40);
 assert.equal(audit.pairedObservations,80);
 assert.equal(audit.omissions,17);
 for(const key of ['committedRecovery','trafficVerified','deploymentEnabled'])assert.equal(audit[key],false);
 for(const row of audit.results){
  const record=await pairedAcl(byId.get(row.id));
  for(const key of ['bucket','code','phase','sequence','detail'])assert.equal(row[key],record[key],row.id);
  assert.notEqual(row.status,'PASS',row.id);
  assert.deepEqual(row.outcomes,record.observations.map(({bucket,code,detail})=>({outcome:bucket,code,detail})));
  assert.equal(row.forecast,row.id==='isolated-address'?'UNKNOWN':'REJECTION_RISK',row.id);
  if(!record.transient)assert.equal(row.syntheticInverse,undefined);
  else assert.equal(row.syntheticInverse,record.sequence==='CANONICAL'?'MODELED_RESTORATION':record.sequence);
 }
 assert.equal(audit.results.filter(row=>row.synthetic==='PASS').length,23);
 assert.equal(audit.results.filter(row=>row.syntheticInverse==='MODELED_RESTORATION').length,4);
});
