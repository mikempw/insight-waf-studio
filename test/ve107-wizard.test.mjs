// Offline eligibility checks and synthetic controller responses only.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {catalog,prepare} from '../public/change-wizard.mjs';
import {planActions} from '../public/plan-actions.mjs';
import {ve107Command,ve107Form,ve107Levels,ve107Profile,ve107Proposal} from '../public/ve-scope107.mjs';

const forms=catalog.flatMap(([m,,...tasks])=>tasks.map(t=>ve107Form(m,t)).filter(form=>form&&!form.merge&&!['attach','udp','waft','wafgraph','wafsig','ldap'].includes(form.family)));
const get=family=>forms.find(f=>f.family===family);
const profile=new Map(ve107Profile.map(id=>[id,'nominal']));
const hash=s=>createHash('sha256').update(s).digest('hex');
const results=name=>JSON.parse(readFileSync(new URL('../evidence/'+name+'-107-live.json',import.meta.url))).trials.map(t=>t.result);

test('nine explicit task selections produce seven distinct proposals matching the recorded commands',()=>{
 assert.equal(forms.length,9);
 assert.equal(new Set(forms.map(f=>f.change)).size,7);
 assert.equal(ve107Form('security','DoS protection').change,ve107Form('afm','DoS profile').change);
 assert.equal(ve107Form('apm','Access policy'),ve107Form('apm','Access profile'));
 assert.equal(ve107Form('swg','Access profile'),null);
 assert.equal(ve107Form('security','Logging profile'),null);
 for(const f of forms){
  assert.ok(Object.isFrozen(f)&&Object.isFrozen(f.rows)&&f.rows.every(Object.isFrozen));
  assert.equal(ve107Proposal(structuredClone(f.rows)),f);
  assert.equal(ve107Command(f.change).undo,f.undo);
  assert.equal(ve107Command(f.change+'\n'),null);
  assert.equal(f.separate,!['filter','bot'].includes(f.family));
  if(f.separate){
   const evidence=results(['cache','resolver'].includes(f.family)?'cache':'detached').filter(x=>x.family===f.family);
   assert.equal(evidence.length,2);
   for(const row of evidence){
    assert.equal(row.modules,'apm,asm,ltm');
    assert.equal(row.proposal,hash(f.change));
    assert.equal(row.inverse,hash(f.undo));
   }
  }else{
   const evidence=results('protection');
   assert.equal(evidence.length,6);
   for(const row of evidence){
    assert.equal(row.modules,'apm,asm,ltm');
    assert.equal(row.batches[f.family==='filter'?0:1].digest,hash(f.change));
   }
   assert.equal(f.undo,'delete '+f.change.split(' ').slice(1,-2).join(' '));
  }
 }
});

test('only explicit fixed selections can reach live review and neither alias can duplicate a change',()=>{
 for(const f of forms){
  for(const levels of [new Map(),profile,new Map(profile).set('swg','none').set('afm','none')]){
   const plan=prepare(f.rows,levels);
   assert.deepEqual(plan.holds,[]);
   assert.deepEqual(plan.changes.map(c=>c.command),f.commands);
   assert.ok(plan.changes.every(c=>c.adapter.mode==='fixed'&&c.adapter.extension&&!c.adapter.apply));
   assert.deepEqual(plan.rollbackOrder,plan.changes.map(c=>c.key).reverse());
   if(f.family==='linked')assert.deepEqual(plan.changes[1].dependsOn,[plan.changes[0].key]);
  }
  const unmarked=f.rows.map(({ve107,...draft})=>draft);
  assert.equal(ve107Proposal(unmarked),null);
  assert.ok(prepare(unmarked).holds.length);
  for(const levels of [new Map([['ltm','nominal']]),new Map(profile).set('afm','nominal'),
   new Map(profile).set('swg','minimum'),new Map(profile).set('asm','none'),new Map(profile).set('apm','ambiguous')]){
   assert.equal(ve107Levels(levels),false);
   const plan=prepare(f.rows,levels);
   assert.ok(plan.holds.length);
   assert.ok(plan.changes.every(c=>!c.command));
  }
  for(const patch of [{ve107:false},{value:'enabled'},{object:'/Common/other'},{address:'192.0.2.1'},
   {command:f.change},{requires:'extra'},{task:'unknown'}]){
   const rows=structuredClone(f.rows);
   Object.assign(rows[0],patch);
   assert.equal(ve107Proposal(rows),null);
   assert.ok(prepare(rows).holds.length);
  }
 }
 const pair=get('linked').rows;
 for(const bad of [[pair[1]],[pair[0]],[pair[1],pair[0]],[...pair,...get('bot').rows],
  forms.filter(f=>f.family==='dos').flatMap(f=>f.rows),[...get('resolver').rows,...get('cache').rows]]){
  assert.equal(ve107Proposal(bad),null);
  assert.ok(prepare(bad).holds.length);
 }
});

function element(tag){
 return {tag,isConnected:true,children:[],setAttribute(){},append(...items){this.children.push(...items)},
  replaceChildren(){this.children=[]}};
}
test('approval binds the exact reviewed inverse and distinguishes a separate recovery check',async t=>{
 const saved=globalThis.document;
 t.after(()=>{if(saved===undefined)delete globalThis.document;else globalThis.document=saved});
 globalThis.document={createElement:element};
 for(const f of forms)for(const valid of [true,false]){
  const parent=element('main'),calls=[],receipt='c'.repeat(64),target='192.0.2.21';
  planActions(parent,async(path,args)=>{
   calls.push([path,args]);
   return {status:'REVIEWED',change:f.change,undo:valid?f.undo:f.undo+'\n',management:target,receipt,risks:[]};
  },f.change,()=>true,target);
  const [panel]=parent.children;
  await panel.children.find(n=>n.tag==='button').onclick();
  assert.deepEqual(calls,[['deployment/review',{change:f.change}]]);
  const text=panel.children.map(n=>n.textContent).join('\n');
  assert.equal(text.includes('Approve and deploy'),valid);
  assert.equal(text.includes('Recovery plan changed'),!valid);
  assert.equal(text.includes('combined rollback'),valid&&!f.separate);
  assert.equal(text.includes('verified recovery separately'),valid&&f.separate);
 }
});
