// Local worker tests. These altered drafts are synthetic and have no assigned
// device outcome. An intermediate failure only withholds the forecast.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {data,editorRows,profileRows,routeRows,recordedBatch} from '../public/recorded-batches.mjs';
import {labBase,pairedLtm,tmshDraft,tmshForecast} from '../public/rc91-tmsh.mjs';
import {vectors} from './rc91-ltm-trial.mjs';
import {batches} from './rc60-prefix.mjs';

function worker(){
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 return async (base,change)=>{
  ctx.result=null;
  await ctx.onmessage({data:{mode:7,strict:true,target:'',network:'',base,change}});
  return structuredClone(ctx.result);
 };
}
const cleanup=(rows,id)=>rows.find(r=>r.id===id&&r.kind==='cleanup').commands.join('\n');
const listener=cleanup(profileRows,'listener');
const attachment=cleanup(routeRows,'tls-attach');
const node='create ltm node /Common/extra address 192.0.2.80';

test('a delete or later profile replacement cannot hide an unresolved or wrongly typed profile',async()=>{
 const run=worker();
 for(const [source,before] of [[listener,'/Common/qa_tls'],[attachment,'/Common/clientssl']]){
  for(const name of ['missing','/Other/missing','/Common/cookie','/Common/serverssl']){
   const text=source.replace(before+' { context',name+' { context');
   for(const change of [text,node+'\n'+text]){
    assert.equal(tmshDraft(change),true);
    assert.equal(recordedBatch(change),null);
    assert.equal(pairedLtm(change),null);
    const tx=await run(labBase,change);
    assert.equal(await tmshForecast(tx,labBase,change,run),'UNKNOWN',change);
    assert.equal(tx.native_verified,false);
   }
  }
 }
});

test('duplicate addresses, interface collisions and reversed dependency teardown require review',async()=>{
 const run=worker();
 const cases=[
  [node,'create ltm node /Common/other address 192.0.2.80','delete ltm node /Common/other','delete ltm node /Common/extra'],
  ['create net vlan /Common/a interfaces add { 1.1 { untagged } }',
   'create net vlan /Common/b interfaces add { 1.1 { untagged } }','delete net vlan /Common/b','delete net vlan /Common/a']
 ];
 for(const source of [listener,attachment,cleanup(profileRows,'self'),cleanup(editorRows,'create-pool')]){
  const lines=source.split('\n'),start=lines.findIndex(line=>line.startsWith('delete '));
  cases.push([...lines.slice(0,start),...lines.slice(start).reverse()]);
 }
 for(const lines of cases){
  const change=lines.join('\n');
  const tx=await run(labBase,change);
  assert.equal(await tmshForecast(tx,labBase,change,run),'UNKNOWN',change);
 }
});

test('prefix checks preserve exact bytes and stop on missing, stale or mismatched reports',async()=>{
 const run=worker(),text=listener.replaceAll('\n','\r\n')+'\r\n';
 const tx=await run(labBase,text);
 const offsets=Array.from(text.matchAll(/^delete /gm),m=>m.index);
 const calls=[];
 const inspect=async (base,prefix)=>{
  assert.equal(base,labBase);
  assert.equal(prefix,text.slice(0,offsets[calls.length]));
  calls.push(prefix);
  return run(base,prefix);
 };
 assert.equal(await tmshForecast(tx,labBase,text,inspect),'ACCEPTANCE_POSSIBLE');
 assert.equal(calls.length,offsets.length);
 for(const fail of [async()=>null,async()=>tx,async()=>{throw Error('offline worker unavailable')},
  async (base,prefix)=>run(base+'\n',prefix),async(base,prefix)=>run(base,prefix.trimEnd())]){
  let checks=0;
  assert.equal(await tmshForecast(tx,labBase,text,(...args)=>{checks++;return fail(...args)}),'UNKNOWN');
  assert.equal(checks,1);
 }
});

test('limit aggregate prefix work before running a worker',async()=>{
 const run=worker();
 const edits=n=>[node+' connection-limit 20',...Array.from({length:n},(_,i)=>
  'modify ltm node /Common/extra connection-limit '+(21+i))].join('\n');
 for(const [base,count,expected] of [[labBase,12,12],[labBase,13,0],[labBase+'#'+'x'.repeat(1024*1024)+'\n',8,0]]){
  const text=edits(count),tx=await run(base,text);
  let calls=0;
  const result=await tmshForecast(tx,base,text,async (original,prefix)=>{calls++;return run(original,prefix)});
  assert.equal(calls,expected);
  assert.equal(result,expected?'ACCEPTANCE_POSSIBLE':'UNKNOWN');
 }
});

test('all previously accepted mixed TMSH examples retain their predictions under prefix replay',async()=>{
 const run=worker();
 const accepted=new Set([...data.groups.map(g=>g.indexes.map(i=>data.lines[i])),
  ...[...editorRows,...profileRows,...routeRows].map(r=>r.commands),...batches(),
  ...vectors().filter(v=>!v.monitor).map(v=>v.commands)].map(lines=>lines.join('\n')));
 assert.equal(accepted.size,197);
 const seen=new Set();
 for(const text of accepted){
  const tx=await run(labBase,text);
  const result=await tmshForecast(tx,labBase,text,async(base,prefix)=>{
   seen.add(prefix);
   return run(base,prefix);
  });
  assert.equal(result,'ACCEPTANCE_POSSIBLE',text);
 }
 assert.equal(seen.size,461);
});
