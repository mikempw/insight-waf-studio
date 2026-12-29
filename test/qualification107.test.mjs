// Replay only the committed, redacted evidence. No target or journal access.
import assert from 'node:assert/strict';
import test from 'node:test';
import fs from 'node:fs';
import {syncBuiltinESMExports} from 'node:module';
import {requireBatch107} from '../lib/qualification107.mjs';
import {vectors,activeVectors} from './module106-survey.mjs';
import {accessVectors} from './access107.mjs';

const cases=[
 ...vectors().filter(([id])=>['cache','resolver','dos','app'].includes(id)),
 ...activeVectors().filter(([id])=>['filter','bot-strict'].includes(id)),
 ...accessVectors().filter(([id])=>id==='access-pair')
];
// The original survey used the short path, which failed validation.
// The completed separate deletion used the generated object path.
const app=cases.find(([id])=>id==='app');
app[2]=['delete sys application service /Common/qa_app.app/qa_app'];
const linked=cases.find(([id])=>id==='access-pair');
const reject=(...args)=>assert.throws(()=>requireBatch107(...args),{message:'UNQUALIFIED_107'});
const cohort=id=>['cache','resolver'].includes(id)?'cache':['filter','bot-strict'].includes(id)?'protection':'detached';

test('seven precise batches cover both slots and preserve the original command arrays',()=>{
 assert.deepEqual(cases.map(([id])=>id).sort(),['access-pair','app','bot-strict','cache','dos','filter','resolver']);
 for(const [id,forward,undo] of cases){
  const snapshot=structuredClone([forward,undo]);
  assert.equal(requireBatch107(Object.freeze(forward),Object.freeze(undo)),true,id);
  assert.deepEqual([forward,undo],snapshot);
  reject(forward,undo,true);
  reject(forward,undo,{productionApproved:true});
 }
});

test('the generated application folder and dependency order are required',()=>{
 reject(app[1],['delete sys application service /Common/qa_app']);
 reject(app[1],['delete sys application service /Common/qa_app.app']);
 const [,forward,undo]=linked;
 reject(forward.toReversed(),undo);
 reject(forward,undo.toReversed());
 reject(forward.toReversed(),undo.toReversed());
 reject([forward.join('\n')],[undo.join('\n')]);
 for(const command of forward)for(const inverse of undo)reject([command],[inverse]);
 for(const changed of [
  forward[1].replace('qa_access','other'),forward[1].replace('default-log-setting','other'),
  forward[1].replace(/ log-settings.*/,''),forward[0]
 ])reject([forward[0],changed],undo);
});

test('neither a partial match nor a composition of observations is a tested batch',()=>{
 for(const [id,forward,undo] of cases){
  for(const mutate of [s=>s+' ',s=>s+'\n',s=>s.replace('/Common/','/Partition/'),s=>s+'; quit',s=>s+'\0']){
   for(const i of forward.keys()){
    reject(forward.with(i,mutate(forward[i])),undo);
    reject(forward,undo.with(i,mutate(undo[i])));
   }
  }
  for(const [other,create,remove] of cases){
   if(id!==other)reject(forward,remove);
   reject([...forward,...create],[...remove,...undo]);
  }
  reject(undo,forward);
 }
 reject(['create security bot-defense profile /Common/qa_bot api-access-strict-mitigation enabled'],
  ['delete security bot-defense profile /Common/qa_bot']);
});

test('only plain, complete string arrays are accepted and getters are never invoked',()=>{
 const [,forward,undo]=cases[0];
 let reads=0;
 const getter=Object.defineProperty([],0,{enumerable:true,get(){reads++;return forward[0]}});
 for(const candidate of [null,undefined,false,{},[],new Array(1),new Array(3),[new String(forward[0])],
  [...forward,undefined],forward[0],getter,new Proxy(forward,{}),Object.assign([...forward],{extra:true}),
  Object.assign([...forward],{[Symbol('extra')]:true}),Object.setPrototypeOf([...forward],null)]){
  reject(candidate,undo);
  reject(forward,candidate);
 }
 reject();reject(forward);
 assert.equal(reads,0);
});

test('only the installed cohort file can prove its batches and a later read cannot reuse prior success',t=>{
 const read=fs.readFileSync;
 let broken,mode;
 const stub=t.mock.method(fs,'readFileSync',(file,...args)=>{
  const bytes=read(file,...args);
  if(!(file instanceof URL)||!file.pathname.endsWith('/evidence/'+broken+'-107-live.json'))return bytes;
  if(mode==='missing')throw Error('fixture unavailable');
  if(mode==='invalid')return '{';
  if(mode==='whitespace')return bytes+' ';
  const record=JSON.parse(bytes);
  const [one,two]=record.trials;
  if(mode==='source')record.source='a'.repeat(40);
  if(mode==='grant')one.grant='f'.repeat(64);
  if(mode==='slot')two.slot=one.slot;
  if(mode==='incomplete')record.trials.pop();
  if(mode==='cleanup')two.result.cleanup=false;
  if(mode==='status')one.result.productionApproved=true;
  if(mode==='scope')one.result.scope='b'.repeat(64);
  if(mode==='inverse')one.result.inverse='0'.repeat(64);
  if(mode==='combined')one.result.combined='CLEAN';
  if(mode==='events')one.result.events=[];
  if(mode==='omitted')delete one.managementRestored;
  return JSON.stringify(record,null,2)+'\n';
 });
 try{
  syncBuiltinESMExports();
  for(broken of ['cache','detached','protection']){
   const covered=cases.filter(([id])=>cohort(id)===broken);
   for(mode of ['missing','invalid','whitespace','source','grant','incomplete','cleanup','status','scope',
    'inverse','combined','events','omitted',...(broken==='detached'?['slot']:[])]){
    for(const [,forward,undo] of covered)reject(forward,undo);
   }
   mode='missing';
   for(const [id,forward,undo] of cases)if(cohort(id)!==broken)assert.equal(requireBatch107(forward,undo),true);
  }
 }finally{
  stub.mock.restore();
  syncBuiltinESMExports();
 }
 for(const [,forward,undo] of cases)assert.equal(requireBatch107(forward,undo),true);
});
