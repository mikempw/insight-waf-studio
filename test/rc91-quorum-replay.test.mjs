import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {spawnSync} from 'node:child_process';
import {quorumIndex,thresholdIndex} from '../scripts/rc91-protocol-index.mjs';
import {quorumVectors} from '../public/rc91-quorum-vectors.mjs';
import {thresholdVectors} from '../public/rc91-threshold-vectors.mjs';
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
 if(process.env.STUDIO_MONITOR_CLI==='1'){
  const r=spawnSync('offline/bin/linux-x86_64/bigip-offline',['review','-'],{env:{},timeout:10000,
   input:JSON.stringify({operation:'verify',mode:'transaction',base,change,rollback,target,strict:true})});
  assert.equal(r.status,{PASS:0,REVIEW:2,FAIL:1}[tx.status]);
  assert.deepEqual(JSON.parse(r.stdout),tx);
 }
 return tx;
}

for(const [part,vectors,indexer,pin] of [
 ['quorum',quorumVectors,quorumIndex,'d08468ddf623ed7f77ddd82557bd5804bc7683e61fb93007decf9dbf574872a2'],
 ['threshold',thresholdVectors,thresholdIndex,'e18c620dd19bb590a9c17cab67e17923c03083c8b1dfec5e01e374b1acd0b768']
]){
 test(part+' compares original and corrected monitor edit decisions to both VEs',async()=>{
  const raw=read('test/rc91-ve-'+part+'.json'),plan=read('test/rc91-'+part+'-plan.json');
  assert.equal(hash(plan),pin);
  const prior=JSON.parse(plan);
  assert.equal(prior.base,hash(labBase));
  const index=indexer(raw);
  assert.equal(index.module,read('public/rc91-'+part+'-data.mjs'));
  const altered=JSON.parse(raw);
  altered.reports[0][0][1]='INCONCLUSIVE';
  assert.throws(()=>indexer(JSON.stringify(altered)));
  const {reports}=JSON.parse(raw);
  let unsafe=0,refused=0,disagreed=0,unknown=0;
  for(const [i,{id,commands}] of vectors().entries()){
   const change=commands.join('\n'),tx=await inspect(labBase,change);
   const forecast=await tmshForecast(tx,labBase,change,inspect);
   const record=await pairedEdit(change);
   assert.ok(record?.edit&&record.validationOnly&&!record.deploymentEnabled);
   assert.equal(await pairedEdit(change+' '),null);
   const [name,digest,,original]=prior.rows[i];
   assert.equal(name,id);
   assert.equal(digest,hash(change));
   for(const [p,report] of reports.entries()){
    const [label,status,code]=report[i];
    assert.equal(label,id);
    const accepted=status==='ACCEPTED';
    if(original==='UNKNOWN')unknown++;
    else if(accepted!==(original==='ACCEPTANCE_POSSIBLE'))disagreed++;
    if(status==='UNCLASSIFIED'){
     assert.equal(code,'5:SYNTAX');
     assert.equal(record.position,5);
     assert.ok(record.syntaxRefused);
     assert.equal(record.bucket,'?');
     refused++;
    }else{
     assert.equal(record.observations[p].outcome,status);
     assert.equal(record.observations[p].code,code);
    }
    if(!accepted){
     assert.equal(forecast,'REJECTION_RISK',id);
     assert.notEqual(tx.status,'PASS',id);
     assert.equal(tx.rollback_gate.verified,false);
     assert.equal((await pairedEdit(record.alternative)).bucket,'A');
    }else if(forecast==='RESTORED_ONLY'){
     assert.equal(tx.status,'REVIEW');
     assert.equal(tx.rollback_gate.verified,false);
     assert.ok(tx.findings.some(f=>f.code==='INTERMEDIATE_REFERENCE'));
     const prefix=commands.slice(0,-1).join('\n');
     assert.equal((await pairedEdit(prefix)).bucket,'R');
     assert.equal(await tmshForecast(await inspect(labBase,prefix),labBase,prefix,inspect),'REJECTION_RISK');
     unsafe++;
    }else assert.equal(forecast,'ACCEPTANCE_POSSIBLE',id);
   }
  }
  assert.deepEqual({unsafe,refused,disagreed,unknown},part==='quorum'?
   {unsafe:8,refused:6,disagreed:4,unknown:22}:{unsafe:0,refused:0,disagreed:2,unknown:18});
 });
}

test('monitor inverses must restore the original rule, including the same minimum',async()=>{
 const rows=thresholdVectors();
 for(const group of ['one','both','all']){
  const {commands}=rows.find(row=>row.id===group+'-inverse');
  const base=serviceBaseline(commands),forward=commands[4];
  const tx=await inspect(base,forward);
  const undo=tx.generated_rollback.script.trimEnd();
  assert.equal(undo,commands[5]);
  const accepted=await pairedEdit(commands.slice(0,5).concat(undo).join('\n'));
  assert.equal(accepted.bucket,'A');
  assert.equal((await inspect(base,forward,undo)).rollback_gate.verified,true);
  for(const row of rows.filter(r=>r.id.startsWith(group+'-')&&/-(partial|conjunction)$/.test(r.id))){
   const failed=await inspect(base,forward,row.commands[5]);
   assert.equal(failed.status,'FAIL');
   assert.equal(failed.rollback_gate.verified,false);
   assert.ok(failed.findings.some(f=>f.code==='ROLLBACK_INCOMPLETE'));
  }
 }
});
