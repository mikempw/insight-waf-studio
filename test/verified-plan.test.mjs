import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {existsSync} from 'node:fs';
import {nativePath} from '../lib/plan-runtime.mjs';
const lacksEngine=!existsSync(nativePath);
import {editorRows,profileRows,routeRows} from '../public/recorded-batches.mjs';
import {ruleBatch,ruleModel,catalog,contract} from '../public/change-wizard.mjs';
import {compileProposal,inverseLines,modelListing,qualifyTransaction} from '../lib/verified-plan.mjs';
import {readback,planRequest,callPlan} from '../lib/plan-mcp.mjs';
import {planJournal} from '../lib/plan-journal.mjs';
import {servicePolicy} from '../scripts/studio-plans.mjs';
import {operation,allowed} from '../access.mjs';
import {outcome} from '../audit.mjs';

const node='create ltm node /Common/shop-node address 192.0.2.12';
const pool='create ltm pool /Common/shop members add { /Common/shop-node:8080 { } }';
const vs='create ltm virtual /Common/web destination /Common/192.0.2.11:80 ip-protocol tcp pool /Common/shop profiles add { /Common/tcp { } }';
const service=[node,pool,vs].join('\n');
const rollback=['delete ltm virtual /Common/web','delete ltm pool /Common/shop','delete ltm node /Common/shop-node'];
const base='sys global-settings { hostname sandbox.invalid }\n';
const priority='modify ltm pool /Sales/api members modify { /Sales/shop:443 { priority-group 16 } }';
test('operator accepts real editor transactions without hardcoded service names or values',()=>{
 assert.deepEqual(compileProposal(service).map(r=>r.command),[node,pool,vs]);
 assert.equal(compileProposal(priority)[0].value,'16');
 assert.deepEqual(inverseLines(compileProposal(service),rollback.join('\n')),rollback);
 for(const bad of [rollback.slice(1),[...rollback,rollback[0]],rollback.map(l=>l.replace('shop-node','other'))])
  assert.throws(()=>inverseLines(compileProposal(service),bad.join('\n')));
 const rows=compileProposal(priority);
 assert.throws(()=>inverseLines(rows,priority.replace('443','444')));
 assert.throws(()=>inverseLines(rows,priority.replace('16','65536')));
});
test('all modeled wizard task forms enter the same typed review boundary',()=>{
 const modeled=catalog.flatMap(([module,,...tasks])=>tasks.filter(task=>contract(module,task).validation!=='intent only'));
 const covered=new Set();
 for(const r of [...editorRows,...profileRows,...routeRows].filter(x=>x.kind==='change')){
  const [row]=compileProposal(r.commands.at(-1));
  covered.add(row.task);
 }
 assert.deepEqual(covered,new Set(modeled));
 assert.equal(covered.size,17);
});
test('each editor task has a populated strict rollback case, with fixed tags blocked separately',
 {skip:lacksEngine},async()=>{
 const passed=new Set();
 for(const r of [...editorRows,...profileRows,...routeRows].filter(x=>x.kind==='change')){
  const cmd=r.commands.at(-1),task=compileProposal(cmd)[0].task;
  let before=ruleModel(ruleBatch(cmd));
  if(before.includes('{ monitor /Common/tcp }')){
   before+='ltm node /Common/populated { address 192.0.2.240 }\n';
   before=before.replaceAll('{ monitor /Common/tcp }','{ members { /Common/populated:80 { address 192.0.2.240 } } monitor /Common/tcp }');
  }
  if(task==='Static route')before+='net vlan /Common/transit { }\nnet self /Common/transit-ip { address 198.51.100.3/24 vlan /Common/transit allow-service none }\n';
  if(task==='Create tagged VLAN'&&cmd.includes(' tag ')){
   await assert.rejects(qualifyTransaction(before,cmd),/ROLLBACK_BLOCK/);
   continue;
  }
  const result=await qualifyTransaction(before,cmd);
  assert.ok(result.undo,task);
  passed.add(task);
 }
 assert.equal(passed.size,17);
});
test('preserve nondefault VLAN attributes and identity while normalizing the VE defaults',()=>{
 const text='net vlan Common/front {\n    dag-adjustment none\n    fwd-mode l3\n    if-index 123\n    tag 10\n}';
 assert.equal(modelListing(text),'net vlan /Common/front {\n    tag 10\n}');
 assert.match(modelListing(text.replace('none','other')),/dag-adjustment other/);
 assert.match(modelListing(text.replace('l3','l2')),/fwd-mode l2/);
 assert.match(modelListing(text.replace('vlan','route')),/if-index 123/);
});
test('the original ordered TLS profile list cannot inject additional commands or switch objects',()=>{
 const rows=compileProposal('modify ltm virtual /Common/site profiles add { /Common/clientssl { context clientside } }');
 const prefix='modify ltm virtual /Common/site profiles replace-all-with { ';
 const script=prefix+'/Common/http { } /Common/tcp { context all } }';
 assert.deepEqual(inverseLines(rows,script),[script]);
 for(const bad of [script.replace('site','other'),script.replace('http','clientssl'),script.replace('http','tcp'),
  script.replace('all }','all } ; quit'),script.replace('context all','untrusted literal'),script.replace('tcp','$(id)')])
  assert.throws(()=>inverseLines(rows,bad));
});
test('strict generated and explicit inverse replay against native Rust and WebAssembly',
 {skip:lacksEngine},async()=>{
 const tests=[
  [base,service,rollback.join('\n')],
  [base,'create net vlan /Common/front\ncreate net self /Common/test address 192.0.2.33/24 vlan /Common/front allow-service none','delete net self /Common/test\ndelete net vlan /Common/front'],
  [base,'create ltm profile client-ssl /Common/test defaults-from /Common/clientssl','delete ltm profile client-ssl /Common/test'],
  [base,'create net route-domain /Common/guest id 42','delete net route-domain /Common/guest'],
  [base+'ltm node /Common/backend { address 192.0.2.7 connection-limit 40 }','modify ltm node /Common/backend connection-limit 100','modify ltm node /Common/backend connection-limit 40']
 ];
 for(const [before,cmd,expected] of tests)assert.equal((await qualifyTransaction(before,cmd)).undo,expected);
 const attach='modify ltm virtual /Common/site profiles add { /Common/clientssl { context clientside } }';
 assert.equal((await qualifyTransaction(ruleModel(ruleBatch(attach)),attach)).undo,
  'modify ltm virtual /Common/site profiles replace-all-with { /Common/tcp { } }');
 await assert.rejects(qualifyTransaction(base,'modify ltm node /Common/missing connection-limit 10'));
 await assert.rejects(qualifyTransaction(base,'create net vlan /Common/front tag 40'));
 await assert.rejects(qualifyTransaction(base+'ltm pool /Common/p { monitor /Common/http }','modify ltm pool /Common/p monitor /Common/tcp'),/RISK_BLOCK/);
});
test('malformed proposals, raw control commands and client assertions cannot reach transport',async()=>{
 for(const change of ['','tmsh '+node,'delete ltm node /Common/shop-node','create ilx workspace /Common/no',
  node+'\n'+node,node+'; reboot',node+'\r',node+'\nsubmit cli transaction',node+' # note',priority+' }',priority.replace('443','99999'),
  node.replace('shop-node','../etc'),node.replace('shop-node','$(id)'),Array(33).fill(node).join('\n')]){
  assert.throws(()=>planRequest('review',{change}),change);
 }
 for(const action of ['review','status','deploy','rollback']){
  const op=operation('/api/deployment/'+action);
  assert.ok(allowed('admin',op));
  for(const role of ['analyst','operator','auditor'])assert.equal(allowed(role,op),false);
  assert.throws(()=>planRequest(action,{approved:true,verified:true,receipt:'a'.repeat(64),change:node}));
 }
 for(const action of ['tools/call','studio_priority_deploy','deploy']){
  await assert.rejects(callPlan(action,{receipt:'a'.repeat(64),approved:true},
   {confirm(){throw Error('unexpected transport')}}),/ACTION|RECEIPT/);
 }
 assert.throws(()=>servicePolicy('{"before":"ok","after":"ok"}'));
 assert.equal(outcome({status:'RECOVERED_FAILURE'}),'failed');
});
test('recursive listings use relative partition paths and named ports',()=>{
 const state='ltm node Common/shop-node {\n    address 192.0.2.12\n}\nltm pool Common/shop {\n    members {\n        Common/shop-node:webcache {\n        }\n    }\n}\nltm virtual Common/web {\n    destination Common/192.0.2.11:http\n    ip-protocol tcp\n    pool Common/shop\n    profiles {\n        Common/tcp { }\n    }\n}\n';
 readback(compileProposal(service),state);
 for(const bad of [state.replace('shop-node:webcache','other:webcache'),state.replace('tcp','udp'),state.replace('192.0.2.12','192.0.2.13'),state+state])
  assert.throws(()=>readback(compileProposal(service),bad),/READBACK/);
});
test('sequential deployments can roll back only in reverse order on the original target',()=>{
 const db=new DatabaseSync(':memory:');
 try{
  const journal=planJournal(db),target='target';
  const plan={kind:'wizard-v1',target,actor:'user',original:'start',boot:'boot',changed:'intermediate'};
  const first=journal.issue(plan),stale=journal.issue(plan);
  const deploy=id=>{journal.move(id,'REVIEWED','DISPATCHING');journal.move(id,'DISPATCHING','RETAINED')};
  const restore=id=>{journal.move(id,'RETAINED','RESTORING');journal.move(id,'RESTORING','RESTORED')};
  deploy(first);
  assert.throws(()=>deploy(stale));
  assert.throws(()=>journal.issue(plan));
  const next={...plan,original:plan.changed,changed:'final'};
  assert.throws(()=>journal.issue({...next,actor:'other'}));
  assert.throws(()=>journal.issue({...next,boot:'new'}));
  const second=journal.issue(next);
  deploy(second);
  assert.throws(()=>restore(first));
  assert.equal(journal.current(target).id,second);
  restore(second);
  assert.equal(journal.current(target).id,first);
  restore(first);
  assert.equal(journal.current(target),undefined);
  assert.throws(()=>restore(first));
 }finally{db.close()}
});
