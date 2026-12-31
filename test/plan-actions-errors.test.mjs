import test from 'node:test';
import assert from 'node:assert/strict';
import {planActions} from '../public/plan-actions.mjs';

function element(tag){
 return {tag,children:[],isConnected:true,setAttribute(){},
  append(child){this.children.push(child)},
  replaceChildren(){this.children=[]}};
}

test('after commit the wizard explains each recovery hold and only offers a status check',async t=>{
 const saved=globalThis.document;
 t.after(()=>{if(saved===undefined)delete globalThis.document;else globalThis.document=saved});
 globalThis.document={createElement:element};
 for(const [code,reason] of [['POST_INVERSE',/validate the rollback commands/],['POST_DRIFT',/compare the running configuration/],
  ['COMMIT_UNCONFIRMED',/lost confirmation/],['POST_STATE',/could not confirm a distinct/]]){
  const parent=element('main'),calls=[],change='modify ltm pool /Common/shop monitor /Common/tcp';
  const undo='modify ltm pool /Common/shop monitor none';
  const receipt='a'.repeat(64);
  planActions(parent,async(op,args)=>{
   calls.push([op,args]);
   if(op==='deployment/review')return {status:'REVIEWED',receipt,change,undo,
    management:'192.0.2.1',service:'192.0.2.2',risks:[]};
   if(op==='deployment/deploy')throw Error('Live check stopped ('+code+').');
   return {status:'DISPATCHING',management:'192.0.2.1',service:'192.0.2.2',receipt,change,undo};
  },change);
  const [panel]=parent.children;
  const buttons=()=>panel.children.filter(e=>e.tag==='button');
  await buttons()[0].onclick();
  await buttons()[0].onclick();
  const message=panel.children.map(e=>e.textContent).join(' ');
  assert.ok(message.includes(code));
  if(['COMMIT_UNCONFIRMED','POST_STATE'].includes(code)){
   assert.match(message,/Deployment outcome unknown/);
   assert.match(message,/may have committed/);
   assert.doesNotMatch(message,/applied the change|enrollment/);
  }else{
   assert.match(message,/Rollback unconfirmed after deployment/);
   assert.match(message,/service health/);
  }
  assert.match(message,reason);
  assert.match(message,/Do not retry deployment or rollback/);
  assert.deepEqual(buttons().map(e=>e.textContent),['Check deployment status']);
  await buttons()[0].onclick();
  assert.equal(buttons().length,0);
  const status=panel.children.map(e=>e.textContent).join(' ');
  assert.match(status,/Journal stage DISPATCHING/);
  assert.match(status,/Do not run these commands/);
  assert.ok(!status.includes(receipt));
  assert.deepEqual(panel.children.filter(e=>e.tag==='pre').map(e=>e.textContent),[change,undo]);
  assert.deepEqual(calls,[['deployment/review',{change}],['deployment/deploy',{receipt}],['deployment/status',{}]]);
 }
});

test('interrupted rollback exposes the journal pair and offers only a read-only refresh',async t=>{
 const saved=globalThis.document;
 t.after(()=>{if(saved===undefined)delete globalThis.document;else globalThis.document=saved});
 globalThis.document={createElement:element};
 const parent=element('main'),calls=[],receipt='a'.repeat(64);
 const change='create ltm node /Common/new address 192.0.2.10\ncreate ltm node /Common/next address 192.0.2.11';
 const undo='delete ltm node /Common/next\ndelete ltm node /Common/new';
 planActions(parent,async(op,args)=>{
  calls.push([op,args]);
  return {status:'RESTORING',receipt,change,undo,management:'192.0.2.1',service:'192.0.2.2',
   delivery:{mode:'LOCAL',state:'READY',last:{op:'rollback',stage:'UNCONFIRMED',created:1000}}};
 });
 const [panel]=parent.children;
 const buttons=()=>panel.children.filter(e=>e.tag==='button');
 await buttons()[0].onclick();
 const status=panel.children.map(e=>e.textContent).join(' ');
 assert.match(status,/Rollback unconfirmed/);
 assert.match(status,/BIG-IP 192\.0\.2\.1 · Journal stage RESTORING/);
 assert.ok(!status.includes(receipt));
 assert.deepEqual(panel.children.filter(e=>e.tag==='pre').map(e=>e.textContent),[change,undo]);
 assert.deepEqual(buttons().map(e=>e.textContent),['Refresh delivery status']);
 await buttons()[0].onclick();
 assert.deepEqual(calls,[['deployment/status',{}],['deployment/status',{}]]);
});
