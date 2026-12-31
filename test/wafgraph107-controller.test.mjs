import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {DatabaseSync} from 'node:sqlite';
import {registerHooks} from 'node:module';
import {EventEmitter} from 'node:events';
import {PassThrough} from 'node:stream';
import {planJournal} from '../lib/plan-journal.mjs';
import {readFileSync,existsSync} from 'node:fs';
import {join} from 'node:path';
import {hash} from '../lib/live-verify.mjs';
import {graphRow,graphScope107,graphAnchor,graphProgram,qualifiedGraph,replayGraphService} from '../lib/wafgraph107-qualification.mjs';
import {planActions} from '../public/plan-actions.mjs';
import {pairedWafGraph107,wafGraph107,ve107Form,ve107Proposal,ve107Command} from '../public/ve-scope107.mjs';
import {prepare} from '../public/change-wizard.mjs';
import {pairedWafGraphGroup107} from '../scripts/paired-groups107.mjs';
import {compileProposal,inverseLines,qualifyTransaction} from '../lib/verified-plan.mjs';
import {requireExtendedQualification} from '../lib/extended-qualification.mjs';
import {pairedState,pairedUndo,pairedShell} from '../lib/paired107.mjs';
import {planRequest,readback} from '../lib/plan-mcp.mjs';
import {builder} from './temporal-attended.mjs';
import {wafGraphFixture} from './waf107-bind.mjs';
import {splitWaf107} from './waf107-split.mjs';

const {change,undo}=wafGraph107,{detached,service}=splitWaf107();
const rows=compileProposal(change),make=await builder();
const absent='STUDIO107 wafgraph asm,ltm ABSENT COMPLETE\n';
const root=hash('parent'),identity=hash('export');
const held='STUDIO107 wafgraph asm,ltm ATTACHED '+root+' '+identity+' COMPLETE\n';
const snapshot=kind=>'17.5.1.6 0.0.25 nominal Standalone '+[kind,'ltm','net'].map(hash).join(' ');
const plan={format:2,change,undo,graphScope:graphScope107,baseline:hash(absent),original:snapshot('empty'),
 changed:snapshot('full'),after:hash(held),...graphAnchor(held),boot:hash('boot'),untouched:hash('saved')};
const bash=process.platform==='win32'?join(process.env.ProgramFiles,'Git/bin/bash.exe'):'/bin/bash';
test('one selector, exact graph and service inverse followed by parent removal, no generic PTY path',()=>{
 assert.equal(graphScope107,wafGraphFixture());
 assert.equal(wafGraph107.service,service.change);
 assert.equal(wafGraph107.create,detached.change);
 assert.equal(undo,service.rollback+'\n'+detached.rollback);
 assert.deepEqual(rows,[graphRow]);
 assert.deepEqual(pairedUndo(rows),undo.split('\n'));
 assert.deepEqual(inverseLines(rows,undo),undo.split('\n'));
 assert.throws(()=>pairedShell(rows));
 for(const bad of [undo+'\n',service.rollback,detached.rollback+'\n'+service.rollback,undo.replace('qa_pool','other')])
  assert.throws(()=>inverseLines(rows,bad));
 for(const bad of [change+' ',change+'\n'+change,change+'\n'+detached.change,service.change,undo,change.toUpperCase()])
  assert.throws(()=>planRequest('review',{change:bad}));
 for(const alter of [{command:detached.change},{merge:service.change},{id:'waft'},{task:'WAF policy'},{extra:true}]){
  const other=[{...graphRow,...alter}];
  assert.throws(()=>make('deploy',plan,other));
  assert.throws(()=>pairedUndo(other));
 }
});
test('current gate and wizard agree. Only two new projected receipts can admit a review',async()=>{
 assert.equal(await replayGraphService(),hash(service.base));
 await assert.rejects(replayGraphService(held));
 const form=ve107Form('asm','Policy attachment');
 const status=pairedWafGraphGroup107();
 assert.equal(status.status,pairedWafGraph107?'VERIFIED':'DISABLED');
 assert.equal(status.rowCount,Number(pairedWafGraph107));
 assert.equal(form,pairedWafGraph107?wafGraph107:null);
 assert.equal(ve107Command(change),form);
 assert.equal(ve107Proposal(wafGraph107.rows),form);
 for(const bad of [{ve107:false},{object:'/Common/other'},{value:'blocking'},{extra:1}]){
  const edits=[{...wafGraph107.rows[0],...bad}];
  assert.equal(ve107Proposal(edits),null);
  assert.ok(prepare(edits).holds.length);
 }
 assert.equal(ve107Proposal([...wafGraph107.rows,...wafGraph107.rows]),null);
 if(!pairedWafGraph107){
  assert.ok(prepare(wafGraph107.rows).holds.length);
  assert.throws(()=>requireExtendedQualification(rows));
  assert.throws(()=>qualifiedGraph(rows,pairedUndo(rows)));
  for(const action of ['inspect','review','deploy'])assert.throws(()=>make(action,plan,rows));
  await assert.rejects(qualifyTransaction(absent,change,plan.original));
  return;
 }
 assert.equal(requireExtendedQualification(rows),true);
 const profile=new Map([['asm','nominal'],['ltm','nominal']]);
 const prepared=prepare(form.rows,profile);
 assert.deepEqual(prepared.holds,[]);
 const [row]=prepared.changes;
 assert.equal(row.command,null);
 assert.equal(row.preview,form.preview);
 assert.equal(row.rollbackPreview,undo);
 for(const profile of [['ltm'],['asm'],['asm','ltm','apm'],['gtm','ltm']])
  assert.ok(prepare(form.rows,new Map(profile.map(k=>[k,'nominal']))).holds.length);
 const reviewed=await qualifyTransaction(absent,change,plan.original);
 assert.equal(reviewed.decision,'REVIEW');
 assert.equal(reviewed.undo,undo);
 assert.equal(reviewed.graphScope,graphScope107);
 assert.match(reviewed.risks[0].reason,/requires review/);
});
test('raw selectors cannot initiate a review, historical rollback requires the full fixed inverse',async t=>{
 const original=globalThis.document;
 t.after(()=>{if(original===undefined)delete globalThis.document;else globalThis.document=original});
 const element=tag=>({tag,isConnected:true,children:[],setAttribute(){},
  append(child){this.children.push(child)},replaceChildren(){this.children=[]}});
 globalThis.document={createElement:element};
 for(const script of [undo,service.rollback]){
  const parent=element('main'),calls=[];
  planActions(parent,async name=>{
   calls.push(name);
   return {status:'RETAINED',receipt:hash('receipt'),change,undo:script,management:'test',service:'test'};
  },change);
  const [panel]=parent.children;
  const buttons=()=>panel.children.filter(c=>c.tag==='button');
  assert.deepEqual(buttons().map(b=>b.textContent),['Check deployment status']);
  await buttons()[0].onclick();
  assert.deepEqual(calls,['deployment/status']);
  assert.equal(buttons().length,Number(script===undo));
  if(script===undo){
   assert.match(buttons()[0].textContent,/Roll back/);
   const text=panel.children.map(c=>c.textContent).join(' ');
   assert.ok(text.includes(wafGraph107.preview)&&text.includes(undo)&&!text.includes(change));
  }
 }
});
test('a visible selection with a missing projection cannot offer a review through the controller',()=>{
 const url=new URL('../scripts/paired-groups107.mjs',import.meta.url);
 const script=`
 import fs from 'node:fs';
 import assert from 'node:assert/strict';
 import {registerHooks,syncBuiltinESMExports} from 'node:module';
 registerHooks({load(url,ctx,next){
  const result=next(url,ctx);
  if(!url.endsWith('/public/ve-scope107.mjs'))return result;
  return {...result,source:String(result.source).replace('pairedWafGraph107=false','pairedWafGraph107=true')};
 }});
 const read=fs.readFileSync;
 let blocked;
 fs.readFileSync=(file,...args)=>{
  if(blocked&&file?.href?.endsWith(blocked))throw Error('Missing projected receipt');
  return read(file,...args);
 };
 syncBuiltinESMExports();
 const group=await import(${JSON.stringify(url.href)});
 const ui=await import(${JSON.stringify(new URL('../public/ve-scope107.mjs',import.meta.url).href)});
 const {prepare}=await import(${JSON.stringify(new URL('../public/change-wizard.mjs',import.meta.url).href)});
 const fixed=ui.ve107Form('asm','Policy attachment');
 assert.equal(ui.ve107Proposal(fixed.rows),fixed);
 const ready=prepare(fixed.rows,new Map([['ltm','nominal'],['asm','nominal']]));
 assert.deepEqual(ready.holds,[]);
 assert.equal(ready.changes[0].command,null);
 assert.equal(ready.changes[0].preview,fixed.preview);
 assert.equal(ready.changes[0].rollbackPreview,fixed.undo);
 for(const slot of [1,2]){
  blocked='/evidence/waf-107-projected-'+slot+'.json';
  assert.equal(group.pairedWafGraphGroup107().status,'HOLD');
  assert.equal(group.pairedWaftGroup107().verified,true);
 }
 `;
 const child=spawnSync(process.execPath,['--input-type=module','-e',script],{encoding:'utf8',windowsHide:true,timeout:30000});
 assert.ifError(child.error);
 assert.equal(child.status,0,child.stderr);
});
test('retained status requires both digests and the exact journal scope even when hidden',()=>{
 assert.equal(pairedState(rows,absent,false),true);
 assert.deepEqual(graphAnchor(held),{graphParent:root,graphIdentity:identity});
 assert.doesNotThrow(()=>readback(rows,held,undo));
 for(const raw of [absent,held.trim(),held+held,held.replace(root,identity),held.replace('asm','apm'),
  held.replace('ATTACHED','TRANSPARENT'),held.replace(identity,'0'),held.replace('wafgraph','waft')])
  assert.throws(()=>readback(rows,raw,undo));
 for(const bad of [{format:1},{graphScope:hash('old')},{undo:service.rollback},{original:plan.changed},
  {after:hash(absent)},{graphParent:hash('other')},{graphIdentity:hash('other')},{untouched:'invalid'},{boot:'bad'}])
  assert.throws(()=>make('rollback',{...plan,...bad},rows));
});
test('MCP restores only the matching retained journal through an isolated fake guest',async()=>{
 const db=new DatabaseSync(':memory:'),journal=planJournal(db),requests=[];
 const actor=hash('actor'),target=hash('device');
 const host={actor,target,guest:['mock'],db,confirm(){},probe:async stage=>stage==='before'};
 const fixture={...plan,kind:'wizard-v1',actor,target};
 const receipt=journal.issue(fixture);
 journal.move(receipt,'REVIEWED','DISPATCHING');
 journal.move(receipt,'DISPATCHING','RETAINED');
 assert.throws(()=>journal.issue({...fixture,change:detached.change,original:fixture.changed}),/PENDING/);
 let drift=true;
 const url=new URL('../lib/plan-mcp.mjs?graph107-mock',import.meta.url).href;
 globalThis.__graph107Mock=(args,program)=>{
  assert.deepEqual(args,['mock']);
  assert.ok(program.includes('action=rollback'));
  const child=new EventEmitter();
  child.stdin=new PassThrough();
  child.stdout=new PassThrough();
  const send=s=>child.stdout.write(s+'\n');
  send('PTY '+plan.changed);
  send('INFO '+plan.boot+' '+plan.untouched);
  send(Buffer.from(drift?held.replace(root,hash('other')):held).toString('base64'));
  send('READY');
  child.stdin.on('data',chunk=>{
   const verb=chunk.toString().trim();
   requests.push(verb);
   assert.ok(['RESTORE','CONFIRM'].includes(verb));
   send(verb==='RESTORE'?'DETACHED':'RESTORED');
  });
  child.stdin.once('end',()=>{child.stdout.end();child.emit('close',0)});
  return child;
 };
 const hook=registerHooks({resolve(name,context,next){
  if(context.parentURL===url&&name==='./plan-runtime.mjs')
   return {shortCircuit:true,url:'data:text/javascript,export const openGuest=globalThis.__graph107Mock'};
  return next(name,context);
 }});
 try{
  const {callPlan}=await import(url);
  if(!pairedWafGraph107)await assert.rejects(callPlan('review',{change},host));
  assert.deepEqual(await callPlan('status',{},host),{status:'RETAINED',receipt,change,undo});
  await assert.rejects(callPlan('rollback',{receipt},host));
  assert.deepEqual(requests,[]);
  assert.equal(journal.current(target).stage,'RETAINED');
  drift=false;
  assert.deepEqual(await callPlan('rollback',{receipt},host),{status:'RESTORED'});
  assert.deepEqual(requests,['RESTORE','CONFIRM']);
  assert.equal(journal.read(receipt).stage,'RESTORED');
  await assert.rejects(callPlan('rollback',{receipt},host));
  assert.deepEqual(requests,['RESTORE','CONFIRM']);
 }finally{hook.deregister();delete globalThis.__graph107Mock;db.close()}
});
test('guest uses the projected parser and starts only after a separate confirmation', {skip:!existsSync(bash)},()=>{
 const read=f=>readFileSync(new URL(f,import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(read('waf107-projection.sh'),read('../lib/wafgraph107-projection.sh'));
 for(const action of pairedWafGraph107?['inspect','review','deploy','rollback']:['rollback']){
  const code=make(action,plan,rows);
  assert.equal(code,graphProgram(action,plan,rows));
  assert.ok(Buffer.byteLength(code)<110000);
  assert.ok(code.includes(read('waf107-projection.sh')));
  assert.ok(code.includes('service_payload='+Buffer.from(service.change).toString('base64')));
  assert.ok(code.includes('remove_service=('+service.rollback.split('\n').map(s=>"'"+s+"'").join(' ')+')'));
  assert.ok(code.includes('echo ATTACH_READY'));
  assert.doesNotMatch(code,/commit_plan|commit_priority|modify sys provision|save sys config|delete security bot-defense|publish asm policy|interactive_check "\$create"/);
  const result=spawnSync(bash,['--noprofile','--norc','-n'],{input:code,encoding:'utf8',timeout:10000,windowsHide:true});
  assert.ifError(result.error);
  assert.equal(result.status,0,result.stderr);
 }
});
