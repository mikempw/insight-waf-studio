import {createHash,generateKeyPairSync,sign,randomUUID} from 'node:crypto';
import {mkdtempSync,rmSync,realpathSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {openJournal} from '../lib/execution-journal.mjs';
import {compareIncidents} from './rc58-review.mjs';
import {recordRetirement,retirementPayload} from '../lib/incident-retirement.mjs';

const sha=x=>createHash('sha256').update(x).digest('hex');
const oldPin=()=>generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'der'}).toString('base64');
const signature=(key,text)=>sign(null,Buffer.from(text),key.privateKey).toString('hex');
export function setup(t,now=750,defer=false){
 const dir=mkdtempSync(join(tmpdir(),'retire-')),path=join(realpathSync(dir),'lab.sqlite');
 const j=openJournal(path,{clock:()=>100});
 const observer=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519');
 const disposition=generateKeyPairSync('ed25519');
 const keys={observer:observer.publicKey,reviewer:reviewer.publicKey};
 const targets=[1,2].map(id=>({id,host:'192.0.2.'+id,mac:'02:00:00:00:00:0'+id,
  name:'lab'+id,modules:id===1?'asm,ltm':'apm,ltm',running:sha('base'+id)}));
 const db=new DatabaseSync(path);
 t.after(()=>{db.close();j.close();rmSync(dir,{recursive:true,force:true})});
 let at=10;
 for(const {host} of targets){
  const scope=sha('scope'+host);
  db.prepare('INSERT INTO rehearsals VALUES(?,?,?,?,?,?,?)')
   .run(scope,sha(host),'fixture-operator','fixture-reviewer',at,90,'QUARANTINED');
  for(const [i,event] of ['APPROVED','STARTED','APPLYING','QUARANTINED'].entries())
   db.prepare('INSERT INTO rehearsal_events(scope,event,at) VALUES(?,?,?)').run(scope,event,at+i);
  at+=4;
 }
 db.prepare('INSERT INTO recovery_authorities VALUES(?,?,?,?,?,NULL)')
  .run(sha('scope'+targets[1].host),oldPin(),oldPin(),sha('old'),17);
 db.exec('UPDATE rehearsal_clock SET watermark=17');
 const pair=db.prepare('SELECT target,scope FROM rehearsals ORDER BY scope').all().map(r=>[r.target,r.scope]);
 const journalDigest=compareIncidents(db,db,targets);
 const challenge=randomUUID(),evidence=sha('sample'),epoch=sha('epoch');
 const trust={...keys,challenge,evidence,activeEpoch:epoch,pair,journalDigest,disposition:disposition.publicKey};
 const started=now-250,finished=now-150,reviewedAt=now-100,since=now-300,expires=now===750?1200:now+60000;
 const observation={result:'OBSERVED',purpose:'empty-lab-baseline',matchedDevices:2,quarantines:2,
  configuredObjects:0,runtimeObjects:0,unchanged:true,historicalRecoveryVerified:false,deploymentEnabled:false,
  reentryAuthorized:false,exclusiveWriterProven:false,challenge,evidence,started,finished};
 const fence=['rc58/exclusive-pair',challenge,evidence,started,finished,epoch,since,expires];
 function complete(at){
 const reviewedAt=at;
 const fenceSignature=signature(observer,JSON.stringify(fence));
 const reviewSignature=signature(reviewer,JSON.stringify(['rc58/review-empty-pair',fence,fenceSignature,
  reviewedAt,'PRESERVE_BOTH_FAILURES']));
 const attestation={epoch,since,expires,reviewedAt,fenceSignature,reviewSignature};
 const request={observation,attestation,decidedAt:defer?at:now-50};
 request.signature=signature(disposition,retirementPayload(db,request,trust,defer?at:now));
 return request;
 }
 if(defer)return {db,path,archive:{trust},observation,epoch,since,expires,complete,syntheticSigners:{observer,reviewer}};
 const request=complete(reviewedAt);
 const archive={trust,request,recordedAt:now};
 const save=()=>recordRetirement(db,request,()=>trust,()=>now);
 return {db,path,archive,save,syntheticSigners:{observer,reviewer}};
}
