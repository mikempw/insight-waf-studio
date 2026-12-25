import test from 'node:test';
import assert from 'node:assert/strict';
import {faststackScript} from './rc91-protocol-trial.mjs';
import {isInspection} from './rc57-authority.mjs';
import {request88} from '../scripts/rc88-recheck.mjs';
import {hash,read} from './rc91-transaction-replay.mjs';

const seen=new Set();
for(const [key,count] of [['fporder',48],['fptcp',48],['fpone',56]]){
 test(key+' only stages the exact permutations and discards them',async()=>{
  const build=(await import('./rc91-'+key+'-vectors.mjs'))[key+'Vectors'];
  assert.throws(()=>build([]));
  const rows=build(),plan=JSON.parse(read('test/rc91-'+key+'-plan.json'));
  assert.equal(rows.length,count);
  assert.equal(plan.rows.length,count);
  assert.ok(isInspection(key+'91')&&!isInspection(key+'91-commit'));
  assert.deepEqual(JSON.parse(request88(key+'-rc91').trimEnd().split('\n').at(-1)).params,
   {name:'bigip_lab_'+key+'_rc91',arguments:{}});
  const script=faststackScript(key);
  const guards=s=>[s.slice(0,s.indexOf('\ntrial ')),s.slice(s.lastIndexOf('\nempty\n'))];
  assert.deepEqual(guards(script),guards(faststackScript('fpcontext')));
  assert.deepEqual(script.match(/submit cli transaction[^']*/g),['submit cli transaction validate-only']);
  assert.doesNotMatch(script,/save sys|load sys|commit cli/);
  assert.deepEqual(script.split('\n').filter(line=>line.startsWith('trial ')),
   rows.map(r=>'trial '+r.id+" '"+r.commands.join("' '")+"'"));
  for(const [i,{id,commands}] of rows.entries()){
   assert.equal(plan.rows[i].id,id);
   const digest=hash(commands.join('\n'));
   assert.equal(digest,plan.rows[i].proposal);
   assert.ok(!seen.has(digest));
   seen.add(digest);
   const [order,form]=id.split('-');
   const words={t:'tcp',h:'http',c:'clientssl',s:'serverssl'};
   const fields=[...order].map(k=>{
    const side=k==='c'?'clientside':k==='s'?'serverside':'all';
    const bare=side==='all'&&(form===words[k]||form==='both');
    return '/Common/'+words[k]+(bare?'':' { context '+side+' }');
   });
   assert.equal(commands[2].split(' profiles add ')[1],'{ '+fields.join(' ')+' } source-address-translation { type automap }');
  }
 });
}

test('stock TLS side controls hold the HTTP and TCP settings fixed',async()=>{
 const {fpsideVectors}=await import('./rc91-fpside-vectors.mjs');
 assert.throws(()=>fpsideVectors(null));
 const rows=fpsideVectors(),script=faststackScript('fpside');
 const plan=JSON.parse(read('test/rc91-fpside-plan.json'));
 assert.equal(rows.length,60);
 assert.equal(new Set(rows.map(r=>r.commands.join('\n'))).size,60);
 assert.deepEqual(script.match(/submit cli transaction[^']*/g),['submit cli transaction validate-only']);
 assert.doesNotMatch(script,/save sys|load sys|commit cli/);
 assert.deepEqual(script.split('\n').filter(line=>line.startsWith('trial ')),
  rows.map(r=>'trial '+r.id+" '"+r.commands.join("' '")+"'"));
 for(const [i,{id,commands}] of rows.entries()){
  assert.equal(plan.rows[i].id,id);
  assert.equal(plan.rows[i].proposal,hash(commands.join('\n')));
  const [shape,...forms]=id.split('-');
  const names=shape==='cs'||shape==='sc'?shape:shape[0];
  assert.equal(forms.length,names.length);
  const body=forms.map((form,index)=>{
   const name=names[index]==='c'?'clientssl':'serverssl';
   const side={front:'clientside',back:'serverside',all:'all'}[form];
   return '/Common/'+name+(side?' { context '+side+' }':form==='empty'?' { }':'');
  });
  assert.equal(commands[2].split(' profiles add ')[1],
   '{ /Common/tcp { context all } /Common/http { context all } '+body.join(' ')+' } source-address-translation { type automap }');
 }
});
