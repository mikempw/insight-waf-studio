import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {spawnSync} from 'node:child_process';
import {backlogIndex} from '../scripts/rc91-protocol-index.mjs';
import {backlogVectors} from '../public/rc91-backlog-vectors.mjs';
import {serviceBaseline} from '../public/rc91-edit-baseline.mjs';
import {labBase,pairedEdit,tmshForecast} from '../public/rc91-tmsh.mjs';
const hash=s=>createHash('sha256').update(s).digest('hex');
const read=name=>readFileSync(name,'utf8').replaceAll('\r\n','\n');
const ctx={atob,TextDecoder,TextEncoder,postMessage:r=>ctx.tx=structuredClone(r)};
runInNewContext(read('public/offline-worker.js'),ctx);
async function inspect(base,change,rollback){
 ctx.tx=null;
 const target='17.5.1.6';
 await ctx.onmessage({data:{mode:rollback?8:7,base,change,network:'',strict:true,
  target:rollback?target+'\n'+rollback:target}});
 const tx=ctx.tx;
 assert.ok(tx.strict&&!tx.error&&!tx.applied&&!tx.native_verified);
 assert.equal(tx.change_report.sha256.proposal,hash(change));
 assert.equal(tx.change_report.sha256.baseline,hash(base));
 if(rollback)assert.equal(tx.change_report.sha256.rollback,hash(rollback));
 if(process.env.STUDIO_LIMITS_CLI==='1'){
  const r=spawnSync('offline/bin/linux-x86_64/bigip-offline',['review','-'],{env:{},timeout:10000,
   input:JSON.stringify({operation:'verify',mode:'transaction',base,change,rollback,target,strict:true})});
  assert.equal(r.status,{PASS:0,REVIEW:2,FAIL:1}[tx.status]);
  assert.deepEqual(JSON.parse(r.stdout),tx);
 }
 return tx;
}

test('the staged edit is compared to both VEs independently of local recovery',async()=>{
 const raw=read('test/rc91-ve-backlog.json'),plan=read('test/rc91-backlog-plan.json');
 assert.equal(hash(plan),'4719de631e8b16debe700332c63bbcd669d8084315920f533683ffd7461931a5');
 const prior=JSON.parse(plan);
 assert.equal(prior.base,hash(labBase));
 assert.equal(backlogIndex(raw).module,read('public/rc91-backlog-data.mjs'));
 const altered=JSON.parse(raw);
 altered.reports[0][0][1]='INCONCLUSIVE';
 assert.throws(()=>backlogIndex(JSON.stringify(altered)));
 const {reports}=JSON.parse(raw);
 assert.deepEqual(reports[0],reports[1]);
 let accepted=0,refused=0,rejected=0;
 for(const [i,{id,commands}] of backlogVectors().entries()){
  const proposal=commands.join('\n'),base=serviceBaseline(commands);
  const [name,digest,,original,,inventory]=prior.rows[i];
  assert.deepEqual([name,digest,original,inventory],[id,hash(proposal),'UNKNOWN',hash(base)]);
  const tx=await inspect(labBase,proposal);
  const record=await pairedEdit(proposal);
  assert.ok(record?.edit&&record.validationOnly&&!record.deploymentEnabled&&!record.rollbackVerified,id);
  assert.equal(await pairedEdit(proposal+' '),null);
  const [label,status,code]=reports[0][i];
  assert.equal(label,id);
  const pass=status==='ACCEPTED';
  const forecast=await tmshForecast(tx,labBase,proposal,inspect);
  assert.equal(forecast,pass?'ACCEPTANCE_POSSIBLE':'REJECTION_RISK',id);
  if(pass){
   accepted++;
   assert.equal(record.bucket,'A');
  }else{
   assert.notEqual(tx.status,'PASS',id);
   assert.equal(tx.rollback_gate.verified,false);
   assert.equal((await pairedEdit(record.alternative)).bucket,'A');
   if(status==='UNCLASSIFIED'){
    assert.equal(code,id.startsWith('invalid-')?'5:SYNTAX':'5:ERROR');
    assert.ok(record.commandRefused&&record.position===5);
    assert.equal(!!record.syntaxRefused,code==='5:SYNTAX');
    assert.equal(record.bucket,'?');
    refused++;
   }else{
    assert.equal(record.bucket,'R');
    assert.equal(record.code,code);
    rejected++;
   }
  }
  if(commands.length===5){
   const delta=commands[4];
   const standalone=await inspect(base,delta);
   assert.equal(await pairedEdit(delta),null);
   assert.equal(await tmshForecast(standalone,base,delta,inspect),forecast,id);
   assert.equal(standalone.rollback_gate.verified,pass,id);
  }
 }
 assert.deepEqual([accepted,rejected,refused],[31,0,6]);
});

test('one missing pool setting blocks each partial undo despite whole-batch validation',async()=>{
 let complete=0,partial=0;
 for(const {id,commands} of backlogVectors().filter(v=>v.commands.length===6)){
  const base=serviceBaseline(commands),forward=commands[4],undo=commands[5]+'\n';
  const change=await inspect(base,forward);
  const supplied=await inspect(base,forward,undo);
  const full=id.endsWith('-inverse');
  assert.equal((await pairedEdit(commands.join('\n'))).bucket,'A',id);
  assert.equal(supplied.rollback_gate.verified,full,id);
  assert.equal(supplied.manual_rollback.matches_baseline,full,id);
  if(full){
   assert.equal(change.generated_rollback.script,undo,id);
   complete++;
  }else{
   assert.notEqual(change.generated_rollback.script,undo,id);
   assert.ok(supplied.findings.some(f=>f.code==='ROLLBACK_INCOMPLETE'),id);
   partial++;
  }
 }
 assert.deepEqual([complete,partial],[9,3]);
});
