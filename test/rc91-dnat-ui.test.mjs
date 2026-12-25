import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {editDestinationPanel} from '../public/rc91-flow.mjs';
import {dnatVectors} from '../public/rc91-dnat-vectors.mjs';
import {serviceBaseline} from '../public/rc91-edit-baseline.mjs';

const ctx={atob,TextEncoder,TextDecoder,postMessage:r=>ctx.output=structuredClone(r)};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);

async function inspect(id){
 const {commands}=dnatVectors().find(r=>r.id===id);
 const supplied=/-(reverse|wrong)$/.test(id),base=serviceBaseline(commands);
 const proposal=commands.slice(4,supplied?5:undefined).join('\n'),undo=supplied?commands[5]+'\n':'';
 const port=id.startsWith('https-')?443:80;
 async function check(flow){
  ctx.output=null;
  await ctx.onmessage({data:{mode:supplied?8:7,base,change:proposal,strict:true,network:'',
   target:'17.5.1.6'+(undo?'\n'+undo:''),flow}});
  assert.ok(ctx.output?.mode==='transaction');
  return ctx.output;
 }
 const original=await check(''),trace=await check(JSON.stringify({source:'192.0.2.8',destination:'198.51.100.101',port,protocol:'tcp'}));
 const render=(change=()=>{})=>editDestinationPanel(original,base,proposal,undo,request=>{
  assert.equal(JSON.parse(request).port,port);
  const copy=structuredClone(trace);
  change(copy);
  return copy;
 },port);
 return {original,render};
}

test('the destination comparison binds both transactions, the client request and each pool member',async t=>{
 const saved=globalThis.document;
 t.after(()=>{if(saved)globalThis.document=saved;else delete globalThis.document});
 globalThis.document={createElement(){return {textContent:'',append(...parts){
  this.textContent+=parts.map(p=>p.textContent).join(' ');
 }}}};
 for(const id of ['https-address-forward','http-port-reverse','https-enable-wrong']){
  const {original,render}=await inspect(id);
  const before=structuredClone(original);
  const panel=await render();
  assert.equal(panel.id,'vEditDestination');
  assert.match(panel.textContent,/No member was selected/);
  assert.ok(panel.textContent.includes('After '+(id.endsWith('-forward')?'generated':'supplied')+' undo'));
  for(const change of [
   tx=>tx.strict=false,tx=>tx.native_verified=true,tx=>tx.applied=true,tx=>tx.forward_status='REVIEW',
   tx=>tx.change_report.sha256.baseline='stale',tx=>tx.change_report.sha256.proposal='stale',
   tx=>tx.change_report.sha256.rollback='stale',tx=>tx.change_report.sha256.network='stale',
   tx=>tx.flow.request.destination='198.51.100.102',tx=>tx.flow.request.port=81,
   tx=>tx.flow.request.sni='shop.example.invalid',tx=>tx.flow.before.pool='/Common/other',
   tx=>tx.flow.after.virtual='/Common/other',tx=>tx.flow.rollback.trace=null
  ])assert.equal(await render(change),null,String(change));
  for(const change of [
   tx=>tx.flow.before.dnat.native_verified=true,tx=>tx.flow.after.dnat.traffic_verified=true,
   tx=>tx.flow.after.dnat.members.reverse(),tx=>tx.flow.after.dnat.members.pop(),
   tx=>tx.flow.after.dnat.members[0].configured_address='missing',
   tx=>tx.flow.after.dnat.members[1].port=4433,tx=>tx.flow.after.dnat.address_mode='unsupported',
   tx=>tx.flow.after.dnat.status='UNRESOLVED',tx=>tx.flow.rollback.trace.dnat.members[0].address='192.0.2.91'
  ])await assert.rejects(render(change));
  assert.deepEqual(original,before);
 }
});
