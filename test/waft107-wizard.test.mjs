// Native/WASM, actual MCP transport and in-memory journal. Only guest
// frames are synthetic. No transport to a target or live grant is used.
import {registerHooks} from 'node:module';
import {DatabaseSync} from 'node:sqlite';
import {EventEmitter} from 'node:events';
import {PassThrough} from 'node:stream';
import test from 'node:test';
import assert from 'node:assert/strict';
import {prepare,changeWizard} from '../public/change-wizard.mjs';
import {ve107Form,pairedWaft107,waft107,pairedUdp107,udp107} from '../public/ve-scope107.mjs';
import {hash} from '../lib/live-verify.mjs';
import {planJournal} from '../lib/plan-journal.mjs';
import {waftTrialScope} from '../lib/waft107-qualification.mjs';

import {udpTrialScope} from '../lib/udp107-qualification.mjs';
const base='17.5.1.6 0.0.25 nominal Standalone ';
const snap=k=>base+[k,'ltm','network'].map(hash).join(' ');
const initial=snap('empty'),boot=hash('boot'),saved=hash('saved');

const management='192.0.2.21';
const visit=n=>[n,...(n.children??[]).flatMap(visit)];
function render(t,doc,api,module,task){
 const el=(tag,textContent='')=>({tag,textContent,children:[],isConnected:true,
  append(...nodes){this.children.push(...nodes)},replaceChildren(...nodes){this.children=nodes},
  setAttribute(k,v){this[k]=v},removeAttribute(k){delete this[k]},get childElementCount(){return this.children.length},
  focus(){},showModal(){this.open=true},close(){this.open=false}});
 for(const [name,value] of Object.entries({window:{addEventListener(){}},document:{createElement:el,documentElement:{dataset:{}}},Option:class{}})){
  const old=Object.getOwnPropertyDescriptor(globalThis,name);
  Object.defineProperty(globalThis,name,{value,configurable:true});
  t.after(()=>{if(old)Object.defineProperty(globalThis,name,old);else delete globalThis[name]});
 }
 const nodes=new Map(),$=id=>{if(!nodes.has(id))nodes.set(id,el('div'));return nodes.get(id)};
 const all=()=>[...visit($('flowContent')),...visit($('flowButtons'))];
 const click=async label=>{
  const button=all().find(n=>n.tag==='button'&&n.textContent===label);
  assert.ok(button,label+' '+$('flowError').textContent);await button.onclick();assert.equal($('flowError').textContent,'');
 };
 const set=(label,value)=>{
  const input=all().find(n=>n.tag==='label'&&n.textContent===label).children[0];
  input.value=value;input.oninput();
 };
 changeWizard({$,el,work:{state:()=>({doc})},api,livePlans:()=>true,verifier:{}});
 $('allModules').onclick();
 all().find(n=>n.className==='moduleGrid').children.find(n=>n.children[0].textContent.startsWith(module.toUpperCase()+' · ')).onclick();
 set('Task',task);
 return {click,set,all};
}

for(const [module,task,enabled,scope,config] of [
 ['asm','WAF policy',pairedWaft107,waftTrialScope,waft107],
 ['gtm','DNS listener',pairedUdp107,udpTrialScope,udp107]
])test(task+' stays separate from drafts through MCP review, retention and rollback',async t=>{
 const udp=module==='gtm',family=udp?'udp':'waft';
 const {change,undo}=config;
 const changed=udp?base+['created','generated','network'].map(hash).join(' '):snap('created');
 const inventory=held=>Buffer.from('STUDIO107 '+family+' '+module+',ltm '+(held?(udp?'PRESENT':'TRANSPARENT'):'ABSENT')+' COMPLETE\n').toString('base64');
 const records=[],frames=[],probes=[];
 const db=new DatabaseSync(':memory:');
 t.after(()=>db.close());
 const url=new URL('../lib/plan-mcp.mjs?synthetic='+family,import.meta.url);
 const hooks=registerHooks({resolve(name,context,next){
  if(context.parentURL===url.href&&name==='./plan-runtime.mjs')return {shortCircuit:true,
   url:'data:text/javascript,export const openGuest=globalThis.__waftGuest#'+family};
  return next(name,context);
 }});
 globalThis.__waftGuest=(args,code)=>{
  assert.equal(args,'fake');
  const action=code.match(/^action='?(\w+)'?$/m)[1],rollback=action==='rollback';
  const child=Object.assign(new EventEmitter(),{stdin:new PassThrough(),stdout:new PassThrough()});
  const line=s=>child.stdout.write(s+'\n');
  const done=s=>{line(s);child.stdout.end();setImmediate(()=>child.emit('close',0))};
  frames.push(action);
  line('PTY '+(rollback?changed:initial));line('INFO '+boot+' '+saved);line(inventory(rollback));
  if(action==='inspect')done('CLOSED');else line('READY');
  child.stdin.on('data',bytes=>{
   const verb=bytes.toString().trim();
   frames.push(verb);
   if(verb==='CLOSE')done('CLOSED');
   else if(verb==='APPLY'){line('APPLIED '+changed);line(inventory(true));line('REVERSIBLE')}
   else if(verb==='RETAIN')done('RETAINED');
   else if(verb==='RESTORE')line('DETACHED');
   else if(verb==='CONFIRM')done('RESTORED');
   else assert.fail(verb);
  });
  return child;
 };
 let callPlan;
 try{({callPlan}=await import(url))}finally{hooks.deregister();delete globalThis.__waftGuest}
 const host={target:hash('target'),actor:hash('operator'),db,guest:'fake',confirm:async()=>true,
  probe:async phase=>{probes.push(phase);return true}};
 const api=async(path,args)=>{
  records.push([path,args]);
  const result=await callPlan(path.split('/')[1],args,host);
  return {...result,management,service:'192.0.2.30'};
 };
 const doc={policy:{name:'private_draft',enforcementMode:'blocking',description:'never send this text'}};
 const original=structuredClone(doc);
 const {click,set,all}=render(t,doc,api,module,task);
 const form=ve107Form(module,task);
 if(!enabled){
  assert.equal(form,null);
  assert.ok(!all().some(n=>n.textContent==='Add fixed configuration'));
  await assert.rejects(callPlan('review',{change},host));
  assert.deepEqual(frames,[]);
  return;
 }
 const levels=new Map([[module,'nominal'],['ltm','nominal']]);
 if(udp)levels.set('lc','none');
 const plan=prepare(form.rows,levels);
 assert.deepEqual(plan.holds,[]);
 assert.equal(plan.changes.length,1);
 assert.equal(plan.changes[0].command,change);
 assert.equal(plan.changes[0].rollbackPreview,undo);
 for(const invalid of [new Map([['apm','nominal'],['ltm','nominal']]),new Map(levels).set('apm','nominal'),
  new Map(levels).set(module,'minimum')])assert.ok(prepare(form.rows,invalid).holds.length);
 for(const patch of [{object:doc.policy.name},{value:'enabled'},{doc},{command:change}]){
  assert.ok(prepare([{...form.rows[0],...patch}]).holds.length);
 }
 await click('Add fixed configuration');
 await click('Continue to dry run');
 set('Strategy (planning only)','Single device');await click('Choose targets');
 set('Planned device names or groups',management);await click('Repository');await click('Review plan');
 const [proposal,inverse,details]=all().filter(n=>n.tag==='pre').map(n=>n.textContent);
 assert.deepEqual([proposal,inverse],[change,undo]);
 assert.deepEqual(JSON.parse(details).changes.map(r=>r.command),[change]);
 assert.doesNotMatch(all().map(n=>n.textContent).join(' '),/private_draft|never send this text/);
 await click('Check on enrolled BIG-IP');
 await click('Approve and deploy to '+management);
 const current=planJournal(db).current(host.target);
 assert.equal(current.stage,'RETAINED');
 const journal=JSON.parse(current.plan);
 assert.equal(journal[family+'Scope'],scope);
 assert.equal(journal.undo,undo);
 assert.doesNotMatch(current.plan,/private_draft|never send this text/);
 await click('Roll back on '+management);
 assert.equal(planJournal(db).current(host.target),undefined);
 const {id:receipt}=current;
 assert.deepEqual(records,[['deployment/review',{change}],['deployment/deploy',{receipt}],['deployment/rollback',{receipt}]]);
 assert.deepEqual(frames,['inspect','review','CLOSE','inspect','deploy','APPLY','RETAIN','rollback','RESTORE','CONFIRM']);
 assert.deepEqual(probes,['before','before','after','before']);
 assert.deepEqual(doc,original);
});
