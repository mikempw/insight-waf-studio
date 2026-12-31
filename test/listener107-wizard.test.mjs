// Synthetic browser coverage. No enrolled target or live evidence is used.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {listener107,listener107Review} from '../public/listener-scope107.mjs';
import {changeWizard,prepare} from '../public/change-wizard.mjs';
import {ve107Command,ve107Form,ve107Proposal} from '../public/ve-scope107.mjs';
import {extendedOperation,extendedQualified} from '../public/extended-operations.mjs';
import {listenerVectors} from './listener107-survey.mjs';

const vectors=listenerVectors();
const lab=vectors.find(row=>row.id==='lab-both');
const draft=extendedOperation('gtm','DNS listener');
const command=draft.compile(draft);

test('the fixed model uses the exact lab service and never qualifies its editable UDP counterpart',()=>{
 assert.equal(Object.isFrozen(listener107)&&Object.isFrozen(listener107.commands),true);
 assert.deepEqual(listener107.commands,lab.commands);
 assert.equal(listener107.change,lab.commands.join('\n'));
 assert.equal(listener107.undo,lab.undo.join('\n'));
 assert.equal(command,vectors.find(row=>row.id==='wizard').commands[1]);
 assert.ok(!lab.commands.includes(command));
 assert.equal(extendedQualified('gtm','DNS listener'),false);
 assert.equal(ve107Form('gtm','DNS listener').family,'udp');
 assert.equal(ve107Command(command),ve107Form('gtm','DNS listener'));
 assert.equal(ve107Proposal([listener107]),null);
 for(const text of [listener107.id,listener107.change,...lab.commands])
  assert.equal(ve107Command(text),null);
 const {changes,holds}=prepare([draft]);
 assert.ok(holds.length);
 assert.equal(changes[0].preview,command);
 assert.equal(changes[0].command,null);
 const script=readFileSync(new URL('../scripts/rc88-offline-build.mjs',import.meta.url),'utf8');
 assert.ok(script.includes("'listener-scope107.mjs'"));
});

test('only whole completed pairs can be modeled, with reverse object order and no deployment route',()=>{
 for(const completed of [1,2,3]){
  const plan=listener107Review(completed);
  assert.equal(plan.status,'MODEL_ONLY');
  assert.equal(plan.deploymentEnabled,false);
  assert.equal(plan.rollbackVerified,false);
  assert.equal(plan.stages.length,completed);
  assert.equal(plan.change,lab.commands.slice(0,2*completed).join('\n'));
  assert.equal(plan.undo,lab.undo.slice(6-2*completed).join('\n'));
  assert.deepEqual(plan.undo.split('\n'),plan.objects.toReversed().map(key=>'delete '+key));
  plan.objects.pop();plan.stages.pop();
  assert.equal(listener107Review(completed).objects.length,completed*2);
 }
 for(const value of [0,-1,4,1.5,Infinity,NaN,null,'3',{},['1'],true,undefined])
  assert.throws(()=>listener107Review(value));
 assert.throws(()=>listener107Review(3,{deploymentEnabled:true,paired:true}));
});

function dom(t){
 for(const key of ['Option','window','document']){
  const old=globalThis[key];
  t.after(()=>{if(old===undefined)delete globalThis[key];else globalThis[key]=old});
 }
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
const visit=node=>[node,...(node.children||[]).flatMap(visit)];

test('the wizard rehearses the fixed service without editing or deploying the single-listener draft',t=>{
 const el=dom(t),nodes=new Map();
 const $=id=>{if(!nodes.has(id))nodes.set(id,el('div'));return nodes.get(id)};
 const all=()=>[...visit($('flowContent')),...visit($('flowButtons'))];
 const click=title=>{
  const button=all().find(n=>n.tag==='button'&&n.textContent===title);
  assert.ok(button,title);
  button.onclick();
  assert.equal($('flowError').textContent,'');
 };
 const set=(title,value)=>{
  const label=all().find(n=>n.tag==='label'&&n.textContent===title);
  assert.ok(label,title);
  const input=label.children[0];
  input.value=value;input.oninput();
 };
 let calls=0;
 changeWizard({$,el,work:{state:()=>({})},api:()=>{calls++},livePlans:()=>true,verifier:{}});
 $('allModules').onclick();
 const grid=all().find(x=>x.className==='moduleGrid');
 grid.children.find(x=>x.children[0].textContent.startsWith('GTM · ')).onclick();
 set('Task','DNS listener');
 click('Use example values');
 const preview=()=>all().find(n=>n.className==='commandPreview').textContent;
 assert.equal(preview(),command);
 set('New DNS listener','/Common/customer_preview');
 const edited=preview();
 assert.match(edited,/customer_preview/);
 const panel=all().find(n=>n.tag==='details'&&n.children[0].textContent.startsWith('Rehearse a separate'));
 const shown=()=>visit(panel).filter(n=>n.tag==='pre').map(n=>n.textContent);
 assert.deepEqual(shown(),[listener107.change,listener107.undo]);
 for(const title of ['1. Network','2. DNS records','3. UDP and TCP listeners']){
  click(title);
  const {change,undo}=listener107Review(Number(title[0]));
  assert.deepEqual(shown(),[change,undo]);
  assert.equal(preview(),edited);
 }
 assert.equal(all().filter(n=>n.textContent==='Fixed configuration tested on both VEs').length,1);
 click('Add to change plan');
 click('Continue to dry run');
 set('Strategy (planning only)','Single device');
 click('Choose targets');
 set('Planned device names or groups','192.0.2.21');
 click('Repository');click('Review plan');
 const text=all().filter(n=>n.tag==='pre').map(n=>n.textContent);
 assert.ok(text.includes(edited));
 assert.ok(!text.some(value=>value.includes('/Common/qa_client')));
 assert.ok(!all().some(n=>n.textContent==='Check on enrolled BIG-IP'));
 assert.equal(calls,0);
});
