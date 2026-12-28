// The fixture supervisor is a separate SSH channel. It owns only temporary
// lab objects. Each Studio operation starts a new guest shell and journal handle.
import {spawn,spawnSync} from 'node:child_process';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {readFileSync,writeFileSync} from 'node:fs';
import {DatabaseSync} from 'node:sqlite';
import assert from 'node:assert/strict';
import {recoveryProgram} from './rc49-service.mjs';
import {cutTrial,cutScope} from './cut106.mjs';
import {negativeTrial} from './negative106.mjs';
import {driftTrial} from './drift106.mjs';
import {exercise106} from './qa106.mjs';
import {temporalTrial} from './temporal-attended.mjs';
import {wizardScope,wizardTrial} from './attended-wizard.mjs';
import {trialHttp} from './rc50-journal.mjs';
import {callPlan} from '../lib/plan-mcp.mjs';
import {change,hash} from '../lib/live-verify.mjs';
import {pairedProfiles} from '../lib/live-qualification.mjs';
import {ledger,request,serveLocal} from '../lib/live-priority.mjs';

const read=f=>readFileSync(new URL(f,import.meta.url),'utf8').replaceAll('\r\n','\n');
const quote=s=>"'"+s.replaceAll("'","'\\''")+"'";
export async function qualifyLive(guest,client,confirm,ref,path,stage,plans=false){
 const fixture=recoveryProgram(ref.modules,ref.running);
 const suffix=read('rc49-service.sh');
 assert.ok(fixture.endsWith(suffix));
 // The supervisor never receives a forward edit. Its emergency inverse is
 // armed only for a verified exact post-image on this disposable service.
 const script=fixture.slice(0,-suffix.length)+read('rc50-channel.sh').split('echo "PLAN')[0]+
  'pending=yes\necho STARTED\nread -r -t 425 -u 3 ack && [[ "$ack" = CLOSE ]] && same "$old" || exit 90\n';
 await confirm();
 stage('setup');
 const child=spawn('/usr/bin/ssh',[...guest,'/bin/bash -c '+quote(script)],{stdio:['pipe','pipe','ignore'],timeout:480000});
 child.stdin.on('error',()=>{});
 const closed=once(child,'close');
 const lines=createInterface({input:child.stdout})[Symbol.asyncIterator]();
 const next=async()=> (await lines.next()).value;
 try{
  assert.equal((await next())?.split(' ')[5]===ref.running,true);
  assert.equal(await next(),'STARTED');
  writeFileSync(path,'',{flag:'wx',mode:0o600,flush:true});
  const phases=[],samples=[];
  // The sandbox measures a new adapter before it can receive production
  // qualification. Require the already paired fixture and native executable.
  // The enclosing controller separately pins the candidate and both guests.
  const previous=read('../evidence/live-1.0.json');
  assert.equal(hash(previous),'b0c40b431c7d7a058c7a1d314bfc6c21278ca24e292e3d5803f429f5a9eb163e');
  assert.equal(hash(readFileSync(new URL('../offline/bin/linux-x86_64/bigip-offline',import.meta.url))),
   '2cf2cd85772bd705adcbbe7843516baab97ca6d2dcccf3d0ade7beccf8448489');
  const profile=pairedProfiles(JSON.parse(previous))[ref.modules];
  assert.ok(profile);
  async function action(name,id,failProbe=false){
   stage(name);
   const db=new DatabaseSync(path);
   try{
    const result=await serveLocal(request(name,id),{guest,target:ref.target,address:'198.18.77.3',confirm,
     journal:ledger(db),profile:(modules,pin)=>{
      assert.equal(modules,ref.modules);
      return pin===profile;
     },probe(){
      const s=trialHttp(client);
      samples.push(s);
      if(failProbe&&s==='B'.repeat(16))throw Error('Injected probe loss');
      return s;
     }});
    phases.push(result.status);
    return result;
   }finally{db.close()}
  }
  if(plans&&typeof plans==='object'){
   const {platform,wave}=plans;
   const run=async()=>{
    if(!wave)return temporalTrial(plans,guest,client,confirm,ref,stage);
    if(cutScope(platform,wave))return cutTrial({...plans,scenario:wave},guest,client,confirm,ref,stage);
    if(wave==='negative')return negativeTrial(plans,guest,client,confirm,ref,stage);
    if(wave==='drift')return driftTrial(plans,guest,client,confirm,ref,stage);
    return {platform,batches:await exercise106(plans,guest,client,confirm,ref,stage)};
   };
   const measured={...(wave?{wave}:{}),...await run()};
   stage('closing');
   child.stdin.end('CLOSE\n');
   const restored=await next(),[code]=await closed;
   if(restored!=='RESTORED'||code!==0){
    stage('fixture-close-'+(restored==='RESTORED'?'restored':'unconfirmed')+'-'+(code??'signal'));
    throw Error('FIXTURE_CLOSE_FAILED');
   }
   return {version:'17.5.1.6',build:'0.0.25',modules:ref.modules,...measured,
    cleanup:true,productionApproved:false,status:'OBSERVED'};
  }
  if(wizardScope(plans)){
   const r=await wizardTrial(plans,guest,client,confirm,ref,path,stage);
   stage('closing');
   child.stdin.end('CLOSE\n');
   assert.equal(await next(),'RESTORED');
   assert.equal((await closed)[0],0);
   if(r.groups)for(const group of Object.values(r.groups))group.cleanup=true;
   return {...r,cleanup:true};
  }
  if(plans==='inventory'){
   // The supervisor has proved the fixture began with zero LTM or network
   // objects. Keep its synthetic readback in the private lab workspace.
   await confirm();
   const listing=spawnSync('/usr/bin/ssh',[...guest,"tmsh -q -c 'cd /; list ltm node recursive; list ltm pool recursive; list ltm virtual recursive; list net vlan recursive'"],
    {stdio:['ignore','pipe','ignore'],timeout:30000,maxBuffer:32768});
   assert.equal(listing.status,0);
   writeFileSync(path+'.fixture',listing.stdout,{flag:'wx',mode:0o600,flush:true});
   stage('captured');
   child.stdin.end('CLOSE\n');
   assert.equal(await next(),'RESTORED');
   assert.equal((await closed)[0],0);
   return {cleanup:true,productionApproved:false,status:'CAPTURED'};
  }
  if(plans){
   const batch='create ltm node /Common/studio_trial_node address 192.0.2.167\ncreate ltm pool /Common/studio_trial_pool members add { /Common/studio_trial_node:18081 { } }';
   const extended=plans==='service';
   const listener=batch+'\ncreate ltm virtual /Common/studio_trial_vip destination /Common/198.18.77.6:18081 ip-protocol tcp pool /Common/studio_trial_pool profiles add { /Common/tcp { } }';
   const tls='modify ltm virtual /Common/qa_vip profiles add { /Common/clientssl { context clientside } }';
   const proposals=extended?[tls,listener]:[batch,change];
   for(const [index,proposal] of proposals.entries()){
    async function tool(verb,args,fail=false){
     stage('plan-'+index+'-'+verb);
     const db=new DatabaseSync(path);
     try{
      const r=await callPlan(verb,args,{guest,db,confirm,target:ref.target,actor:hash('attended'),
       probe(phase){
        const s=trialHttp(client);
        samples.push(s);
        return s===(!extended&&index&&phase==='after'?'B':'A').repeat(16)&&!(fail&&phase==='after');
       }});
      phases.push(r.status);
      return r;
     }finally{db.close()}
    }
    const {receipt,status}=await tool('review',{change:proposal});
    assert.equal(status,'REVIEWED');
    // The enrolled service speaks HTTP. Only validate its TLS conversion
    // and exact profile list inverse, without changing the traffic path.
    if(extended&&!index)continue;
    const commit=await tool('deploy',{receipt});
    stage(commit.status+'-'+(commit.reason||'OK'));
    assert.equal(commit.status,'RETAINED');
    assert.equal((await tool('status',{})).receipt,receipt);
    await assert.rejects(tool('deploy',{receipt}),/CONSUMED/);
    assert.equal((await tool('rollback',{receipt})).status,'RESTORED');
    if(index===0){
     const again=await tool('review',{change:proposal});
     const failed=await tool('deploy',{receipt:again.receipt},true);
     assert.equal(failed.status,'RECOVERED_FAILURE');
     assert.equal(failed.reason,'SERVICE');
    }
   }
   stage('closing');
   child.stdin.end('CLOSE\n');
   assert.equal(await next(),'RESTORED');
   assert.equal((await closed)[0],0);
   return {version:'17.5.1.6',build:'0.0.25',modules:ref.modules,proposals:proposals.map(hash),
    phases,samples,replayRejected:true,cleanup:true,productionApproved:false,status:'OBSERVED'};
  }
  const review=await action('review');
  assert.equal(review.status,'REVIEWED');
  const applied=await action('deploy',review.receipt);
  assert.equal(applied.status,'RETAINED');
  await confirm();
  const retained=trialHttp(client);
  assert.equal(retained,'B'.repeat(16));
  await assert.rejects(action('deploy',review.receipt),/CONSUMED/);
  assert.equal((await action('rollback',review.receipt)).status,'RESTORED');
  const again=await action('review');
  assert.equal((await action('deploy',again.receipt,true)).status,'RECOVERED_FAILURE');
  const db=new DatabaseSync(path,{readOnly:true});
  try{
   const events=db.prepare('select stage from history order by rowid').all().map(r=>r.stage);
   assert.equal(events.join(','),'REVIEWED,DISPATCHING,RETAINED,RESTORING,RESTORED,REVIEWED,DISPATCHING,RESTORING,RESTORED');
  }finally{db.close()}
  stage('closing');
  child.stdin.end('CLOSE\n');
  assert.equal(await next(),'RESTORED');
  assert.equal((await closed)[0],0);
  return {version:'17.5.1.6',build:'0.0.25',modules:ref.modules,profile,offline:review.offline,
   phases,retained,samples,replayRejected:true,cleanup:true,productionApproved:false,status:'QUALIFIED'};
 }catch(err){
  if(/^[A-Z_]{2,40}$/.test(err.message)){stage('failure-'+err.message);console.error('Qualification step',err.message)}
  throw err;
 }finally{child.stdin.end();await closed}
}
