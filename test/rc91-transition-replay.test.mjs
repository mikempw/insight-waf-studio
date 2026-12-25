import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {spawnSync} from 'node:child_process';
import {checkTransitionReceipt,transitionScript} from './rc91-protocol-trial.mjs';
import {transitionVectors} from './rc91-transition-vectors.mjs';
import {serviceBaseline} from '../public/rc91-edit-baseline.mjs';
import {labBase,tmshForecast} from '../public/rc91-tmsh.mjs';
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

test('each staged prefix is bound to the two unchanged VEs',async()=>{
 const source=read('test/rc91-ve-transition.json');
 assert.equal(hash(source),'2661900af6599590856dd88c56fc5c8ce6144da94b77248a006ca755ae5c009c');
 const receipt=JSON.parse(source);
 checkTransitionReceipt(receipt);
 const [first,second]=receipt.reports;
 assert.deepEqual(first,second);
 const altered=structuredClone(receipt);
 altered.reports[0].pop();
 assert.throws(()=>checkTransitionReceipt(altered));
 const plan=read('test/rc91-transition-plan.json');
 assert.equal(hash(plan),'76710a0f28c635f2f7220160b4adb7a04c6e6be431b807610912f43e92e03240');
 const {base,rows}=JSON.parse(plan);
 assert.equal(base,hash(labBase));
 const vectors=transitionVectors();
 const script=transitionScript();
 assert.deepEqual(script.match(/submit cli transaction[^']*/g),['submit cli transaction validate-only']);
 assert.doesNotMatch(script,/save sys|load sys|commit cli/);
 assert.equal(new Set(vectors.map(v=>v.commands.join('\n'))).size,26);
 assert.deepEqual(script.split('\n').filter(l=>l.startsWith('trial ')),
  vectors.map(r=>'trial '+r.id+" '"+r.commands.join("' '")+"'"));
 let accepted=0,rejected=0,held=0;
 for(const [i,{commands,id}] of vectors.entries()){
  const text=commands.join('\n'),inventory=serviceBaseline(commands);
  const [name,digest,,,,initial]=rows[i];
  assert.deepEqual([name,digest,initial],[id,hash(text),hash(inventory)]);
  const [label,status,code]=first[i];
  assert.equal(label,id);
  const tx=await inspect(labBase,text);
  const forecast=await tmshForecast(tx,labBase,text,inspect);
  if(status==='MCPD_REJECTED'){
   assert.equal(tx.status,'FAIL',id);
   assert.equal(tx.rollback_gate.verified,false,id);
   assert.equal(forecast,'REJECTION_RISK',id);
   assert.equal(code,id==='pool-first'?'01020036:3':'0107006b:3');
   rejected++;
  }else{
   assert.equal(status,'ACCEPTED',id);
   if(['bare-disable','bare-hidden','bare-cap-last','bare-disable-last','listener-last'].includes(id)){
    assert.equal(forecast,'RESTORED_ONLY',id);
    assert.equal(await tmshForecast(tx,labBase,text), 'UNKNOWN',id);
    held++;
   }else{
    assert.equal(forecast,'ACCEPTANCE_POSSIBLE',id);
    assert.equal(tx.status,'PASS',id);
   }
   accepted++;
  }
 }
 assert.deepEqual([accepted,rejected,held],[23,3,5]);
});
