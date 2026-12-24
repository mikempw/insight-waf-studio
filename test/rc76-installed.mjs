// Docker fixture only. Temporary credentials, journal, and lock.
import assert from 'node:assert/strict';
import {prepareDisposition} from "./lib/retirement-handoff.mjs";
import {assessRequalification,reviewMessage} from './lib/requalification.mjs';
import {randomUUID,sign} from 'node:crypto';
import {reviewAuthority} from './lib/disposition-broker.mjs';
import {unlinkSync,readFileSync,statSync,writeFileSync,existsSync,mkdirSync,chmodSync,chownSync} from 'node:fs';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {setTimeout as wait} from 'node:timers/promises';
import {setup} from './test/rc64-disposition-fixture.mjs';
import {digest} from './lib/authority-service.mjs';
import {disposition,installedBroker} from './lib/disposition-broker.mjs';

assert.ok(existsSync('/.dockerenv')&&process.cwd()==='/tmp/lab'&&process.getuid()===0);
const {db,path,archive:{trust},observation,epoch,since,expires,complete,syntheticSigners}=setup({after(){}},Date.now(),true);
const encode=key=>key.export({format:'der',type:'spki'}).toString('base64');
export const pins={journalDigest:trust.journalDigest,pair:trust.pair,observer:encode(trust.observer),
 reviewer:encode(trust.reviewer),disposition:encode(trust.disposition)};
const children=[];
const creds='/run/provider-credentials';
const custody='/run/insight-custody';
function write(file,value){
 writeFileSync(file,typeof value==='string'?value:JSON.stringify(value));
 chownSync(file,0,2005);
 chmodSync(file,0o640);
}
function run(cmd,args,options={}){
 const child=spawn(cmd,args,{stdio:'inherit',env:{},...options});
 children.push(child);
 return child;
}
async function ready(file){
 for(let i=0;i<100&&!existsSync(file);i++)await wait(20);
 assert.ok(existsSync(file),file);
}
let holder,reviewKey;
export async function start(policy,coordinator){
 for(const dir of [creds,'/run/insight-provider','/var/lib/insight-provider']){
  if(!existsSync(dir))mkdirSync(dir);
  chmodSync(dir,0o700);
  chownSync(dir,2005,2005);
 }
 reviewKey=coordinator;
 const {inventory,journalDigest,pair}=policy;
 write(creds+'/policy',policy);
 write(creds+'/bindings',{inventory,journalDigest,pair});
 write(creds+'/coordinator',coordinator.privateKey.export({format:'pem',type:'pkcs8'}).toString());
 mkdirSync(custody);

 write(custody+'/fence.json',{policy:digest(policy),epoch,since,expires,exclusive:true,ownersFenced:true,independentCustody:true});
 holder=run('/usr/bin/flock',['-x','-F',custody+'/fence.json','/usr/bin/sleep','55']);
 const enroll=run(process.execPath,['scripts/approval-provider.mjs','--enroll'],{uid:2005,gid:2005,env:{CREDENTIALS_DIRECTORY:creds}});
 assert.equal((await once(enroll,'exit'))[0],0);
 run(process.execPath,['scripts/approval-provider.mjs'],{uid:2005,gid:2005,env:{CREDENTIALS_DIRECTORY:creds}});
 await ready('/run/insight-provider/internal.sock');
 run('/usr/bin/python3',['-I','-S','-B','rc76-listener.py']);
 await ready('/run/insight-approvals/provider.sock');
 return {listening:true,close(){for(const child of children)child.kill();this.listening=false}};
}
export async function exercise(){
 const channel=installedBroker();
 const file='/run/insight-provider/request.json';
 const {inventory,journalDigest,pair}=channel.policy;
 const replies=[];
 const relay={policy:channel.policy,exchange(action,data){
  const reply=channel.exchange(action,data);
  replies.push(reply);
  if(reply==='WAITING'){
   assert.equal(statSync(file).mode&0o7777,0o600);
   assert.deepEqual(JSON.parse(readFileSync(file)),{schema:1,policy:digest(channel.policy),inventory,journalDigest,pair,
    epoch,since,expires,observation});
   write(custody+'/decision.json',{kind:'retirement',request:complete(Date.now())});
  }
  return reply;
 }};
 assert.equal(await prepareDisposition(path,observation,inventory,relay),'READY');
 assert.deepEqual(replies,['WAITING','READY']);
 const {request}=JSON.parse(readFileSync(custody+'/decision.json'));
 const result=disposition(path,request.observation,channel.policy.inventory,channel);
 assert.equal(result.status,'RETIRED_UNVERIFIED');
 assert.equal(result.deploymentEnabled,false);
 assert.equal(db.prepare("SELECT COUNT(*) AS n FROM rehearsals WHERE state='QUARANTINED'").get().n,2);
 const {challenge,evidence}=request.observation;
 const probe=()=>channel.exchange('check',{epoch:request.attestation.epoch,challenge,evidence});
 assert.equal(probe().exclusive,true);
 const stopped=once(holder,'exit');
 holder.kill();
 await stopped;
 assert.throws(probe);
 await prospective(channel,file);
 console.log('Full provider retirement retained both locks. Lost writer lock denied.');
}

async function prospective(channel,file){
 const {inventory:anchor,journalDigest:incident,pair}=channel.policy;
 const receipt=channel.exchange('retrieve',{pair,journalDigest:incident});
 for(const old of [file,custody+'/decision.json',custody+'/fence.json'])unlinkSync(old);
 const since=Date.now(),epoch=digest('prospective'),expires=since+60000;
 const window={epoch,since,expires,exclusive:true,formerOwnersFenced:true,independentCustody:true};
 write(custody+'/fence.json',{policy:digest(channel.policy),epoch,since,expires,exclusive:true,
  ownersFenced:true,independentCustody:true});
 holder=run('/usr/bin/flock',['-x','-F',custody+'/fence.json','/usr/bin/sleep','55']);
 await wait(60);
 const observations=[digest('a'),digest('b')];
 function sample(started,finished){
  const challenge=randomUUID();
  return {...observation,started,finished,challenge,evidence:digest([challenge,anchor,incident,observations,started,finished])};
 }
 const previous=sample(since-200,since-150),current=sample(since+10,since+30);
 const context={anchor,incident,observations,previous,observation:current};
 const controller=digest('process'),adapter=digest('adapter');
 const binding={controller,adapter,inventory:anchor,journalDigest:incident,previousEvidence:previous.evidence,
  challenge:current.challenge,evidence:current.evidence};
 const replies=[];
 const relay={...channel,exchange(action,data){
  const response=channel.exchange(action,data);
  if(action!=='prepareReview')return response;
  replies.push(response);
  if(response==='WAITING'){
   const {started,finished}=current;
   assert.deepEqual(JSON.parse(readFileSync(file)),{schema:1,policy:digest(channel.policy),inventory:anchor,
    journalDigest:incident,pair,epoch,since,expires,review:{binding,samples:observations,started,finished},
    receiptDigest:digest(receipt)});
   const {observer,reviewer}=syntheticSigners;
   const at=Date.now();
   const message=reviewMessage(context,{...receipt,trust},{...binding,...window,observer:observer.publicKey,
    reviewer:reviewer.publicKey,coordinator:reviewKey.publicKey},at);
   const signed=(key,text)=>sign(null,Buffer.from(text),key.privateKey).toString('hex');
   const grant=signed(reviewKey,message);
   const body=JSON.stringify(['rc64/observe',digest(message),grant]);
   const witness=signed(observer,body);
   const review=signed(reviewer,JSON.stringify(['rc64/review',digest(body),witness,at,'REVIEW_ONLY']));
   write(custody+'/decision.json',{kind:'review',receipt,binding,window,message,proof:{grant,witness,reviewedAt:at,review}});
  }
  return response;
 }};
 const authority=reviewAuthority(relay,context,controller,adapter);
 const assessment=assessRequalification(path,context,authority);
 assert.deepEqual(replies,['WAITING','READY']);
 assert.equal(assessment.status,'READY_FOR_INDEPENDENT_REVIEW');
 assert.equal(assessment.quarantines,2);
 assert.equal(assessment.deploymentEnabled,false);
 assert.equal(assessment.reentryAuthorized,false);
 console.log('Prospective synthetic review checked both samples and retained both quarantines.');
}
