// Only the trusted service host can supply the original authority, database
// identity and private channel. Never construct this context from an MCP call.
import {lstatSync,realpathSync} from 'node:fs';
import {dirname} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {evaluateReadiness,readinessScope} from './rc47-readiness.mjs';
import {deploymentJournal} from './rc88-deployment-journal.mjs';
import {priorityAdapter,priorityDigests} from './pool-priority-adapter.mjs';
import {servePoolMcp} from './pool-mcp-service.mjs';

function check(ok){
 if(!ok)throw Error('Service storage or authority unavailable');
}

// The service must reopen the previously provisioned file. A new or empty
// database could silently lose reservations after a failed deployment.
export function openServiceJournal({path,device,inode}){
 check(process.platform==='linux'&&process.getuid()!==0);
 const uid=BigInt(process.getuid());
 function current(){
  check(realpathSync(path)===path);
  const parent=lstatSync(dirname(path),{bigint:true});
  const file=lstatSync(path,{bigint:true});
  check(parent.isDirectory()&&parent.uid===uid&&(parent.mode&0o077n)===0n&&
   file.isFile()&&file.uid===uid&&file.nlink===1n&&(file.mode&0o077n)===0n&&
   file.size>0n&&file.dev===device&&file.ino===inode);
  return true;
 }
 current();
 // Do not run schema initialization on a replacement database.
 const db=new DatabaseSync(path,{enableDoubleQuotedStringLiterals:false});
 try{
  current();
  check(db.prepare("SELECT count(*) AS n FROM sqlite_schema WHERE type='table' AND name='deployments'").get().n===1);
  const ledger=deploymentJournal(db);
  const guarded=fn=>(...args)=>{
   current();
   const result=fn(...args);
   current();
   return result;
  };
  return Object.freeze({begin:guarded(ledger.begin),status:guarded(ledger.status),
   record:guarded(ledger.record),current,close:()=>db.close()});
 }catch(error){db.close();throw error}
}

export async function runPoolService(plan,evidence,host){
 const scope=readinessScope(plan);
 const decision=evaluateReadiness(plan,evidence);
 if(!scope||!decision.deploymentEnabled||decision.blockers.length)
  return {status:'HOLD',blockers:decision.blockers,dispatched:false};
 const p=Object.freeze({...plan});
 check(p.proposal===priorityDigests.proposal&&p.inverse===priorityDigests.inverse&&p.probeCount===16);
 const proof=structuredClone(evidence);
 const {epoch,expires}=proof.reservation;
 const journal=openServiceJournal(host.storage);
 let claimed=false;
 try{
  const authority={
   checkOriginal(target,s,e,op){
    const now=Date.now();
    return target===p.target&&s===scope&&e===epoch&&now<expires&&
     journal.current()&&host.authority.checkOriginal(target,s,e,op)===true&&
     (claimed||evaluateReadiness(p,proof,Date.now()).deploymentEnabled)&&Date.now()<expires;
   },
   claimDispatch(s,id,e,nonce){
    if(claimed||s!==scope||id!==p.requestId||e!==epoch||
     !this.checkOriginal(p.target,s,e,'consume'))return false;
    claimed=host.authority.claimDispatch(s,id,e,nonce)===true;
    return claimed;
   }
  };
  check(authority.checkOriginal(p.target,scope,epoch,'connect'));
  const {input,output,device}=await host.bindAuthenticatedPeer(scope,p.adapter,epoch);
  try{
   check(authority.checkOriginal(p.target,scope,epoch,'connect'));
   const adapter=priorityAdapter(p,epoch,expires,device);
   const status=await servePoolMcp({input,output,adapter,authority,journal,plan:p,epoch});
   return {scope,status};
  }finally{
   input?.destroy();
   output?.destroy();
  }
 }finally{journal.close()}
}
