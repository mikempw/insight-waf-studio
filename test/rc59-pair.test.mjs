import {test} from 'node:test';
import assert from 'node:assert/strict';
import {pairTrial,lockScript} from './rc59-pair.mjs';
function setup(){
 const owners=new Map();
 function command(i,key,op){
  if(op==='acquire'){
   if(owners.has(i))return 'BUSY';
   owners.set(i,key);return 'ACQUIRED';
  }
  if(op==='absent')return owners.has(i)?'BUSY':'ABSENT';
  if(owners.get(i)!==key)throw Error('lost');
  if(op==='check')return 'OWNED';
  if(op==='release'){owners.delete(i);return 'RELEASED'}
  throw Error('bad verb');
 }
 return {owners,command};
}
test('partial contention cannot release a peer owned by someone else',()=>{
 const {owners,command}=setup();
 owners.set(1,'another');
 assert.throws(()=>pairTrial(command,()=>assert.fail()));
 assert.deepEqual([...owners],[[1,'another']]);
});
test('failed observations release only owned reservations on both devices',()=>{
 const {owners,command}=setup();
 assert.throws(()=>pairTrial(command,()=>{throw Error('drift')}),/drift/);
 assert.equal(owners.size,0);
 assert.throws(()=>pairTrial(command,()=>{owners.set(1,'changed');return {result:'OBSERVED'}}),/reservations/);
 assert.deepEqual([...owners],[[1,'changed']]);
});
test('paired review requires contention and cleanup before reporting evidence',()=>{
 const {owners,command}=setup();
 const result=pairTrial(command,()=>({result:'OBSERVED',reentryAuthorized:false}));
 assert.equal(owners.size,0);
 assert.equal(result.cooperative.contendersBlocked,4);
 assert.equal(result.reentryAuthorized,false);
 const mac='00:00:00:00:00:01';
 assert.throws(()=>lockScript(mac,'../bad','acquire'));
 assert.throws(()=>lockScript(mac,'a'.repeat(64),'unknown'));
 assert.throws(()=>lockScript('wrong','a'.repeat(64),'release'));
});
