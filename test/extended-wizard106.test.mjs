// Test DOM only. No connected controller, enrollment or appliance access.
import test from 'node:test';
import assert from 'node:assert/strict';
import {registerHooks} from 'node:module';
import * as wizard from '../public/change-wizard.mjs';
import {extendedOperation,extendedQualified} from '../public/extended-operations.mjs';

const forms=wizard.catalog.flatMap(([module,,...tasks])=>tasks.map(task=>extendedOperation(module,task)).filter(Boolean));
const row=({module,task,object,value,address})=>({module,task,object,value,address});
const get=task=>forms.find(op=>op.task===task);

test('typed forms retain the original offline model boundary and never trust supplied commands',()=>{
 assert.equal(forms.length,36);
 assert.equal(wizard.catalog.flatMap(([m,,...tasks])=>tasks.map(t=>wizard.contract(m,t))).filter(x=>x.modelTargets.length).length,17);
 for(const op of forms){
  const input=row(op);
  const qualified=extendedQualified(op.module,op.task);
  const adapter=wizard.contract(op.module,op.task);
  assert.equal(adapter.extension,true);
  assert.equal(adapter.mode,qualified?'qualified':'candidate');
  assert.equal(adapter.apply,false);
  assert.deepEqual(adapter.modelTargets,[]);
  assert.deepEqual(adapter.fields,[op.objectLabel,op.valueLabel,...(op.addressLabel?[op.addressLabel]:[])]);
  const command=op.compile(input);
  assert.equal(wizard.compileStep(input),command);
  const {changes:[x],holds}=wizard.prepare([{...input,command:'delete ltm virtual /Common/other',preview:'spoof'}]);
  assert.equal(x.preview,command);
  assert.equal(x.command,qualified?command:null);
  assert.equal(holds.length===0,qualified);
  assert.throws(()=>wizard.ruleModel([{...x,command}]),/no offline rule model/);
  const bad={...input,value:op.value+'\nsubmit cli transaction'};
  assert.throws(()=>wizard.compileStep(bad));
  const invalid=wizard.prepare([bad]);
  assert.ok(invalid.holds.length);
  assert.equal(invalid.changes[0].preview,null);
  assert.equal(invalid.changes[0].command,null);
  if(op.requires.length){
   const disabled=wizard.prepare([input],new Map([[op.requires[0],'none']]));
   assert.ok(disabled.holds.some(reason=>reason.includes('provisioning')));
  }
 }
});

test('typed dependency order, ambiguous targets and transaction size are visible before review',()=>{
 const entries=['Firewall policy','Rule list','Address list'].map(task=>row(get(task)));
 const {changes,rollbackOrder}=wizard.prepare(entries);
 assert.deepEqual(changes.map(x=>x.task),entries.map(x=>x.task).reverse());
 assert.deepEqual(rollbackOrder,changes.map(x=>x.key).reverse());
 assert.deepEqual(changes[2].dependsOn,[changes[1].key]);
 const dns=wizard.prepare([row(get('Wide IP')),row(get('DNS pool'))]);
 assert.deepEqual(dns.changes[1].dependsOn,[dns.changes[0].key]);
 const repeated=wizard.prepare([row(get('iRule')),row(get('Rule reference'))]);
 assert.ok(repeated.holds.some(h=>h.includes('repeated edits')));
 const oversized=wizard.prepare(Array.from({length:33},(_,i)=>({...row(get('Chain reference')),object:'/Common/profile'+i})));
 assert.ok(oversized.holds.some(h=>h.includes('32 commands')));
 for(const [task,reason] of [['Application service','01020036'],['Access profile','01070295'],['iRule','TMSH']]){
  assert.ok(wizard.prepare([row(get(task))]).holds.some(h=>h.includes(reason)));
 }
});

function mockDOM(t){
 const old=new Map(['window','document','Option'].map(k=>[k,globalThis[k]]));
 t.after(()=>{for(const [k,v] of old)if(v===undefined)delete globalThis[k];else globalThis[k]=v});
 const el=(tag,textContent='')=>({tag,textContent,children:[],isConnected:true,
  append(...items){this.children.push(...items)},replaceChildren(...items){this.children=items},
  get childElementCount(){return this.children.length},
  setAttribute(k,v){this[k]=v},removeAttribute(k){delete this[k]},
  focus(){},close(){this.open=false},showModal(){this.open=true}});
 globalThis.document={createElement:el,documentElement:{dataset:{}}};
 globalThis.window={addEventListener(){}};
 globalThis.Option=class {};
 return el;
}
function session(el,apiWizard=wizard){
 const nodes=new Map(),calls=[];
 const $=id=>{if(!nodes.has(id))nodes.set(id,el('div'));return nodes.get(id)};
 const visit=node=>[node,...(node.children||[]).flatMap(visit)];
 const all=()=>[...visit($('flowContent')),...visit($('flowButtons'))];
 const button=title=>all().find(x=>x.tag==='button'&&x.textContent===title);
 const click=title=>{
  assert.ok(button(title),title);
  button(title).onclick();
  assert.equal($('flowError').textContent,'',title);
 };
 const input=label=>{
  const field=$('flowContent').children.find(node=>node.tag==='label'&&node.textContent===label);
  assert.ok(field,label);
  return field.children[0];
 };
 const set=(label,v)=>{const field=input(label);field.value=v;field.oninput()};
 const select=op=>{
  const grid=all().find(x=>x.className==='moduleGrid');
  grid.children.find(x=>x.children[0].textContent.startsWith(op.module.toUpperCase()+' · ')).onclick();
  set('Task',op.task);
 };
 const review=()=>{
  click('Continue to dry run');
  set('Strategy (planning only)','Single device');
  click('Choose targets');
  set('Planned device names or groups','192.0.2.21');
  click('Repository');click('Review plan');
 };
 const forbidden=()=>{calls.push('unexpected verification');throw Error('Unexpected verification')};
 apiWizard.changeWizard({$,el,work:{state:()=>({})},livePlans:()=>true,
  verifier:{evidence:forbidden,checkPlan:forbidden,stage:forbidden},api:async(...args)=>{
   calls.push(args);return {status:'NO_TARGET'};
  }});
 $('allModules').onclick();
 return {$,all,input,set,click,button,select,review,calls};
}

test('all extended forms render, retain example fields, and reach exactly their permitted review controls',t=>{
 const el=mockDOM(t);
 for(const op of forms){
  const ui=session(el);
  ui.select(op);
  ui.click('Use example values');
  assert.equal(ui.input(op.objectLabel).value,op.object);
  assert.equal(ui.input(op.valueLabel).value,op.value);
  if(op.singleton)assert.equal(ui.input(op.objectLabel).readOnly,true);
  if(op.addressLabel)assert.equal(ui.input(op.addressLabel).value,op.address);
  const command=op.compile(row(op));
  assert.ok(ui.all().some(n=>n.className==='commandPreview'&&n.textContent===command));
  ui.click('Add to change plan');
  ui.click('Edit');
  assert.equal(ui.input(op.valueLabel).value,op.value);
  ui.click('Add to change plan');
  ui.review();
  assert.ok(ui.all().some(n=>n.tag==='pre'&&n.textContent===command));
  assert.equal(!!ui.button('Check on enrolled BIG-IP'),extendedQualified(op.module,op.task));
  for(const title of ['Verify offline','Review rollback','Check on trusted VE','Approve simulation','Execute changes'])
   assert.equal(ui.button(title),undefined,title);
  assert.deepEqual(ui.calls,[]);
 }
});

test('an invalid edit clears the previous preview and switching tasks restores the correct draft',t=>{
 const ui=session(mockDOM(t));
 const op=get('DNS listener');
 ui.select(op);ui.click('Use example values');
 ui.set(op.addressLabel,'192.0.2.23');
 ui.set('Task','DNS pool');
 ui.set('Task',op.task);
 assert.equal(ui.input(op.addressLabel).value,'192.0.2.23');
 ui.set(op.addressLabel,'192.0.2.23; bad');
 assert.ok(!ui.all().find(n=>n.className==='commandPreview').textContent.includes('create gtm'));
 ui.button('Add to change plan').onclick();
 assert.ok(ui.$('flowError').textContent);
 assert.equal(ui.button('Continue to dry run'),undefined);
});

test('only a qualified form in the current single-device revision can request enrolled review',async t=>{
 const el=mockDOM(t);
 // Isolated UI fixture. The real qualification registry is never modified.
 const page=new URL('../public/change-wizard.mjs?test-view',import.meta.url);
 const registry=new URL('../public/extended-operations.mjs',import.meta.url);
 const source='export {extendedOperation} from '+JSON.stringify(registry.href)+
  '; export const extendedQualified=(module,task)=>module==="sys"&&task==="NTP";';
 const loader=registerHooks({resolve(name,ctx,next){
  if(ctx.parentURL===page.href&&name==='./extended-operations.mjs')
   return {shortCircuit:true,url:'data:text/javascript,'+encodeURIComponent(source)};
  return next(name,ctx);
 }});
 let mock;
 try{mock=await import(page.href)}finally{loader.deregister()}
 const ui=session(el,mock);
 const op=get('NTP');
 const classic={module:'ltm',task:'Create node',object:'/Common/qa_node',value:'192.0.2.8'};
 for(const entries of [[row(op),classic],[classic,row(op)],[row(op),row(op)]]){
  assert.ok(mock.prepare(entries).holds.some(h=>h.includes('single-change plan')));
 }
 ui.select(op);ui.click('Use example values');ui.click('Add to change plan');
 ui.review();
 const previous=ui.button('Check on enrolled BIG-IP');
 assert.ok(previous);
 ui.click('Back');ui.click('Review plan');
 await previous.onclick();
 assert.deepEqual(ui.calls,[]);
 await ui.button('Check on enrolled BIG-IP').onclick();
 assert.deepEqual(ui.calls,[['deployment/review',{change:op.compile(row(op))}]]);
 const mixed=session(el,mock);
 for(const entry of [op,get('Chain reference')]){
  mixed.select(entry);mixed.click('Use example values');mixed.click('Add to change plan');
 }
 mixed.review();
 assert.equal(mixed.button('Check on enrolled BIG-IP'),undefined);
 assert.equal(mixed.button('Verify offline'),undefined);
 assert.deepEqual(mixed.calls,[]);
});

test('both paired URL category profiles can review a single entry while conflicting inventory and mixed plans stay preview-only',()=>{
 const op=get('Category'),input=row(op);
 for(const active of ['apm','asm']){
  const levels=new Map([['ltm','nominal'],['asm','none'],['apm','none'],['urldb','none']]);
  levels.set(active,'nominal');
  assert.equal(wizard.prepare([input],levels).changes[0].command,op.compile(input));
  for(const module of ['gtm',active==='apm'?'asm':'apm']){
   const held=wizard.prepare([input],new Map(levels).set(module,'nominal'));
   assert.ok(held.holds.length);
   assert.equal(held.changes[0].command,null);
  }
  const mixed=wizard.prepare([input,row(get('NTP'))],levels);
  assert.ok(mixed.changes.every(x=>!x.command&&!!x.preview));
 }
});

test('schedule activation is restricted to the inverse, including on a complete inventory',()=>{
 const op=get('Database settings');
 for(const active of ['asm','apm']){
  const levels=new Map([['ltm','nominal'],['asm','none'],['apm','none'],['urldb','none']]);
  levels.set(active,'nominal');
  const allowed=wizard.prepare([row(op)],levels);
  assert.equal(allowed.changes[0].command,op.compile(op));
  const held=wizard.prepare([{...row(op),value:'true'}],levels);
  assert.equal(held.changes[0].command,null);
  assert.ok(held.holds.some(h=>h.includes('previously enabled')));
 }
});
