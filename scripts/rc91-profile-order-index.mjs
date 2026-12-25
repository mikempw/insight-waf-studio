// Match the UI generator independently against the original frozen proposals.
// Duplicate controls must agree on both devices and across groups.
import assert from 'node:assert/strict';
import {writeFileSync} from 'node:fs';
import {checkFaststackReceipt} from '../test/rc91-protocol-trial.mjs';
import {hash,read,inspect} from '../test/rc91-transaction-replay.mjs';
import {orderVectors} from '../public/rc91-profile-orders.mjs';
import {labBase} from '../public/rc91-tmsh.mjs';

const pins={
 fporder:['9343b7d46e41647c2074ca1fae4929f1b6f37e8b85678d34c496f58ead669103','382840f51bd3cabcf6d063b14393d4ca1276a64e342c59a61c558820a330f3aa'],
 fptcp:['5dd67ec61057ae121a8da6cf3057b608b9fb4181db85d9b4b84bdc2fb9c36a4b','43f6fb4e9ab475dcc66890668ecdef1feeffa57941c9cb2467271aa262a760e6'],
 fpone:['596b264e2dbddeb6d780640d09144e00361f33d7116a2703b88f14d4f3abe703','5925e0e724e78c3b45f393663173095416a9b73c7578e56333bbf44b19880873'],
 fpside:['96b9b7d456a09d02b0d5e12d8da828a8fe7341ba1687e96703d81bbeb0f56457','f6d2c5dcf4488027866f03956a2d0718d33885dbbeeff13dbb6c28cf89e4e6db']
};

export async function orderIndex(){
 const baseline=hash(labBase),profiles=['asm,ltm','apm,ltm'],rows={};
 const byHash=new Map(orderVectors.map(row=>[hash(row.commands.join('\n')),row]));
 assert.equal(byHash.size,208);
 const signatures=new Set();
 let repeats=0;
 for(const [scope,[forecast,receipt]] of Object.entries(pins)){
  const raw=read('test/rc91-ve-'+scope+'.json'),plan=read('test/rc91-'+scope+'-plan.json');
  assert.equal(hash(raw),receipt);
  assert.equal(hash(plan),forecast);
  const {rows:expected,baseline:original}=JSON.parse(plan);
  assert.equal(original,baseline);
  const r=checkFaststackReceipt(scope,JSON.parse(raw));
  assert.ok(!signatures.has(r.evidence)&&r.unchanged&&r.validationOnly&&!r.deploymentEnabled);
  signatures.add(r.evidence);
  assert.deepEqual(r.profiles,profiles);
  const [one,two]=r.reports;
  assert.deepEqual(one,two);
  assert.equal(expected.length,one.length);
  for(const [i,[trial,status,code]] of one.entries()){
   assert.equal(expected[i].id,trial);
   const key=expected[i].proposal,row=byHash.get(key);
   assert.ok(row,trial);
   if(rows[key]){
    assert.deepEqual(rows[key].slice(0,3),[row.id,status,code]);
    repeats++;
    continue;
   }
   const tx=await inspect(labBase,row.commands.join('\n'));
   const ok=status==='ACCEPTED';
   assert.deepEqual([tx.status,tx.rollback_gate.verified],[ok?'PASS':'FAIL',ok],trial);
   assert.equal(tx.change_report.sha256.proposal,key);
   assert.equal(tx.change_report.sha256.baseline,baseline);
   if(!ok)assert.equal(status,'MCPD_REJECTED');
   rows[key]=[row.id,status,code,r.finished,tx.status,null];
  }
 }
 assert.equal(repeats,4);
 assert.equal(Object.keys(rows).length,208);
 for(const [digest,row] of byHash){
  const item=rows[digest];
  if(item[1]==='ACCEPTED')continue;
  const target=orderVectors.find(v=>v.order===row.order&&v.form==='all');
  const other=hash(target.commands.join('\n'));
  assert.notEqual(other,digest);
  assert.deepEqual(rows[other].slice(1,3),['ACCEPTED',null]);
  const advice=['http','tcp','both'].includes(row.form)?
   'Keep the order. Give TCP and HTTP their own { context all } blocks so the following profile settings are unambiguous.':
   'Keep the order. Set client SSL to clientside and server SSL to serverside for the attached profiles.';
  item[5]=[other,advice];
 }
 return {version:'17.5.1.6',build:'0.0.25',profiles,baseline,rows};
}

if(import.meta.main){
 const data=JSON.stringify(await orderIndex());
 const code='// Generated from four paired validation-only profile order trials.\nexport default '+data+';\n';
 const file='public/rc91-profile-order-data.mjs';
 if(process.argv.includes('--write'))writeFileSync(file,code);
 else assert.equal(read(file),code);
 console.log(hash(data));
}
