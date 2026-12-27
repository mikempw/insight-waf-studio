// Linux only. Run from a separate checkout with the attended-lab feature.
// The operator supplies two existing pinned SSH sessions. Never add an SSH
// key to a VE or change the authentication mode of a shipped controller.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {connect,observe} from './rc94-isolated.mjs';
import {labClient} from '../lab-client.mjs';
import {runAction} from '../lib/action-tools.mjs';
const hash=s=>createHash('sha256').update(s).digest('hex');

export async function checkPair(host,sockets,anchor,pins){
 const change='create ltm node /Common/studio_trial_node address 192.0.2.167';
 const results=[];
 for(const index of [0,1]){
  const link=connect(host,sockets,anchor,index),before=observe(link,index);
  const ip=link.target.host,owner='attended';
  assert.ok(readFileSync(pins,'utf8').split('\n').some(line=>line.startsWith(ip+' ')));
  const env={STUDIO_VERIFY_VE:'yes',BIND:'127.0.0.1',HOME:process.env.HOME,VE_USER:'root',
   VE_HOST:ip,VE_PINS:pins,VE_KEY:sockets[index]};
  const client=labClient(env,user=>user===owner);
  const call=(op,b)=>runAction('verify/'+op,b,args=>client.action(op,args,owner));
  try{
   const inspected=await call('inspect',{});
   assert.equal(inspected.version,'17.5.1.6');
   assert.equal(inspected.build,'0.0.25');
   assert.ok(inspected.sha256===hash(inspected.base)&&inspected.host===ip);
   const args={id:inspected.id,confirm:ip,change};
   const result=await call('compare',args);
   assert.ok(result.state==='verified'&&result.unchanged&&result.validationOnly&&
    result.rehearsed&&result.deploymentApproved===false&&result.agreement==='BOTH_PASS'&&
    result.proposal===hash(change)&&result.inverse===hash('delete ltm node /Common/studio_trial_node\n'));
   await assert.rejects(call('compare',args),/Inspect/);
   results.push({slot:index+1,version:result.version,build:result.build,state:result.state,
    native:result.native,agreement:result.agreement,validationOnly:true,unchanged:true,
    inverse:result.inverse,proposal:result.proposal,replayRefused:true});
  }finally{
   client.discard(owner);
   assert.ok(JSON.stringify(before)===JSON.stringify(observe(link,index)));
  }
 }
 return results;
}
