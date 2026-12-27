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
 for(const [code,reason] of [['POST_INVERSE',/validate the rollback commands/],['POST_DRIFT',/compare the running configuration/]]){
  const parent=element('main'),calls=[],change='modify ltm pool /Common/shop monitor /Common/tcp';
  const receipt='a'.repeat(64);
  planActions(parent,async(op,args)=>{
   calls.push([op,args]);
   if(op==='deployment/review')return {status:'REVIEWED',receipt,change,undo:'modify ltm pool /Common/shop monitor none',
    management:'192.0.2.1',service:'192.0.2.2',risks:[]};
   if(op==='deployment/deploy')throw Error('Live check stopped ('+code+').');
   return {status:'DISPATCHING',management:'192.0.2.1',service:'192.0.2.2'};
  },change);
  const [panel]=parent.children;
  const buttons=()=>panel.children.filter(e=>e.tag==='button');
  await buttons()[0].onclick();
  await buttons()[0].onclick();
  const message=panel.children.map(e=>e.textContent).join(' ');
  assert.ok(message.includes(code));
  assert.match(message,/Rollback unconfirmed after deployment/);
  assert.match(message,reason);
  assert.match(message,/service health/);
  assert.match(message,/Do not retry deployment or rollback/);
  assert.deepEqual(buttons().map(e=>e.textContent),['Check deployment status']);
  await buttons()[0].onclick();
  assert.equal(buttons().length,0);
  assert.deepEqual(calls,[['deployment/review',{change}],['deployment/deploy',{receipt}],['deployment/status',{}]]);
 }
});
