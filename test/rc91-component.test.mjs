import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {componentFor} from '../public/rc91-component.mjs';
import {components} from '../public/rc91-state-data.mjs';
import {pairs,templates} from '../public/rc91-pair-templates.mjs';
import {verification} from '../public/verification.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const provision='sys provision sslo { level nominal }\n';
const merge=ids=>ids.map(i=>templates[i]).join('');
const pair=key=>merge(pairs.find(row=>row[0]===key)[1]);

test('only exact reviewed SSLO pairs resolve to a separate component',async()=>{
 const inputs=pairs.filter(([key])=>key.split('+').includes('sslo'));
 assert.equal(inputs.length,17);
 assert.equal(components.length,17);
 for(const [key,ids,bad] of inputs){
  const change=merge(ids),row=await componentFor(change);
  assert.ok(row&&Object.isFrozen(row),key);
  assert.equal(row.pair,hash(change));
  assert.deepEqual(row,components.find(c=>c.pair===row.pair));
  assert.equal(row.text,change.replace(provision,''));
  assert.doesNotMatch(row.text,/provision|sslo/i);
  assert.equal(typeof row.accepted,'boolean');
  assert.equal(typeof row.controlRejected,'boolean');
  for(const edit of [merge(bad),row.text,merge(ids.toReversed()),change.trimEnd(),
   change.replaceAll('\n','\r\n'),change+'# note\n',change+provision,
   change.replace('nominal','none'),change.replace(/rc91_|qa_tenant/,'changed_')]){
   assert.equal(await componentFor(edit),null,key);
  }
 }
 for(const edit of [provision,null,undefined,'',{},pair('ltm+asm')])
  assert.equal(await componentFor(edit),null);
});

// In-memory review dialog running both packaged WASM workers.
function editor(t){
 const nodes=new Map(),contexts=new Map(),downloads=[],checks=[],prompts=[];
 const ui={accept:true};
 function node(){
  return {options:[],value:'',defaultValue:'',dataset:{},children:[],textContent:'',
   querySelectorAll:()=>[],querySelector:()=>node(),addEventListener(){},focus(){},scrollIntoView(){},
   close(){this.open=false},
   // DOM append accepts text alongside elements (the paired hold details).
   append(...items){
    this.children.push(...items.map(item=>typeof item==='string'?{textContent:item,children:[]}:item));
   },
   replaceChildren(...items){this.children=[];this.append(...items)},
   get lastElementChild(){return this.children.at(-1)},
   get isConnected(){return all().includes(this)}};
 }
 const $=id=>{if(!nodes.has(id))nodes.set(id,node());return nodes.get(id)};
 const descendants=n=>[n,...n.children.flatMap(descendants)];
 const all=()=>descendants($('vItems'));
 const button=()=>all().find(n=>n.id==='vCheckComponent');
 const contents=()=>all().map(n=>n.textContent).join('\n');
 class Worker{
  constructor(path){
   assert.ok(['/offline-worker.js','/rc88-native-worker.js'].includes(path));
   if(!contexts.has(path)){
    const ctx={TextEncoder,TextDecoder,atob,postMessage:result=>ctx.result=result};
    runInNewContext(readFileSync('public'+path,'utf8'),ctx);
    contexts.set(path,ctx);
   }
   this.ctx=contexts.get(path);
  }
  async postMessage(data){
   checks.push({...data,oldSaveDisabled:$('vSave').disabled,oldAction:!!button()});
   await this.ctx.onmessage({data});
   this.onmessage({data:structuredClone(this.ctx.result)});
  }
  terminate(){}
 }
 const globals={window:node(),document:{createElement:node},Worker,
  confirm:msg=>{prompts.push(msg);ui.onPrompt?.();return ui.accept}};
 for(const [key,value] of Object.entries(globals)){
  const prior=Object.getOwnPropertyDescriptor(globalThis,key);
  globalThis[key]=value;
  t.after(()=>{if(prior)Object.defineProperty(globalThis,key,prior);else delete globalThis[key]});
 }
 const verifier=verification({$,work:{state:()=>({})},download:(_,body)=>downloads.push(JSON.parse(body))});
 t.after(()=>verifier.clear());
 async function run(proposal,profile='asm,ltm'){
  $('vClear').onclick();
  $('verifyDialog').open=true;
  $('vFormat').value='merge';
  $('vMerge').value=proposal;
  $('vLabProfile').value=profile;
  await $('vUseLab').onclick();
  await $('vRun').onclick();
 }
 return Object.assign(ui,{$,run,button,contents,checks,prompts,downloads});
}

test('a confirmed smaller draft invalidates the old proof and reruns both checks on the same profile',async t=>{
 const {$,run,button,contents,checks,prompts,downloads}=editor(t);
 for(const profile of ['asm,ltm','apm,ltm'])for(const [key] of pairs.filter(([key])=>key.split('+').includes('sslo'))){
  const original=pair(key),component=await componentFor(original),baseline=modeledBaseline(profile);
  await run(original,profile);
  assert.equal($('vState').textContent,'Change blocked',contents());
  assert.equal($('vBack').textContent,'Blocked');
  const action=button();
  assert.ok(action,contents());
  assert.ok(contents().includes(component.text));
  const before=checks.length;
  await action.onclick();
  assert.match(prompts.at(-1),/without SSLO provisioning/);
  assert.equal($('vMerge').value,component.text);
  assert.equal(button(),undefined);
  assert.equal(checks.length,before+2);
  for(const check of checks.slice(before)){
   assert.equal(check.base,baseline);
   assert.equal(check.change,component.text);
   assert.equal(check.oldSaveDisabled,true);
   assert.equal(check.oldAction,false);
  }
  assert.match(contents(),/Component only[\s\S]*original pair remains blocked/);
  const status=$('vTx').textContent;
  assert.ok(['PASS','REVIEW'].includes(status),contents());
  if(key==='asm+sslo')assert.equal(status,'PASS');
  if(key==='gtm+sslo')assert.equal(status,'REVIEW');
  assert.equal($('vSend').disabled,true);
  if(status==='REVIEW')assert.equal($('vBack').textContent,'Blocked');
  $('vSave').onclick();
  const report=downloads.pop();
  assert.equal(report.tx.change_report.sha256.proposal,hash(component.text));
  assert.equal(report.tx.change_report.sha256.baseline,hash(baseline));
  assert.equal(report.sendable,false);
  assert.equal(report.device,null);
 }
});

test('cancellation, edits and stale review actions never replace user input',async t=>{
 const ui=editor(t),{$,run,button,prompts,checks,contents}=ui;
 const original=pair('ltm+sslo');
 await run(original);
 const action=button(),before=checks.length;
 assert.ok(action,contents());
 ui.accept=false;
 await action.onclick();
 assert.equal($('vMerge').value,original);
 assert.equal(prompts.length,1);
 ui.accept=true;
 $('vMerge').value=original+' ';
 await action.onclick();
 assert.equal(prompts.length,1);
 $('vMerge').value=original;
 ui.onPrompt=()=>{$('vMerge').value=original+'# edited\n'};
 await action.onclick();
 assert.equal($('vMerge').value,original+'# edited\n');
 assert.equal(checks.length,before);
 $('vMerge').oninput();
 $('vMerge').value=original;
 await action.onclick();
 assert.equal(button(),undefined);
 assert.equal(prompts.length,2);
 for(const change of [original+' ',provision,pair('ltm+asm')]){
  await run(change);
  assert.equal(button(),undefined);
 }
});
