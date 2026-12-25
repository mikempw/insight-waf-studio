import {faststackVectors} from './rc91-faststack-vectors.mjs';
import {labBase} from './rc91-tmsh.mjs';

const binding='05263b84cb516473879a5c4fd31e3c6cd19dbf6d7b646d76fc77e44b6d31de11';
const rows=faststackVectors();
const byText=new Map(rows.map(r=>[r.commands.join('\n'),r]));
async function digest(text){
 const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(text));
 return Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,'0')).join('');
}

// The caller must independently check the lab baseline, strict result and any
// supplied rollback. This receipt describes only validation of the forward batch.
export async function pairedFaststack(text){
 if(arguments.length!==1||typeof text!=='string'||text.length>4096||!byText.has(text))return null;
 try{
  const snapshot=JSON.stringify((await import('./rc91-faststack-data.mjs')).default);
  if(snapshot.length>100000||await digest(snapshot)!==binding)return null;
  const {version,build,baseline,profiles,rows:records}=JSON.parse(snapshot);
  if(version!=='17.5.1.6'||build!=='0.0.25'||baseline!==await digest(labBase))return null;
  const vector=byText.get(text),proposalSha256=await digest(text);
  const [id,status,code,finished,strict,comparison]=records[proposalSha256];
  if(id!==vector.id)return null;
  let alternative=null;
  if(comparison){
   const [hash,advice]=comparison;
   const [otherId,outcome,,,check]=records[hash];
   const other=rows.find(r=>r.id===otherId);
   if(!other||other.group!==vector.group||other.source!==vector.source||
      outcome!=='ACCEPTED'||check!=='PASS'||otherId===id)return null;
   const commands=other.commands.join('\n');
   if(await digest(commands)!==hash)return null;
   alternative=Object.freeze({text:commands,advice,trafficReview:status==='ACCEPTED',
    eligible:false,rollbackVerified:false,deploymentEnabled:false,nativeVerified:false});
  }
  return Object.freeze({id,status,code,strict,finished,version,build,profiles:Object.freeze(profiles),
   proposalSha256,baselineSha256:baseline,alternative,validationOnly:true,eligible:false,
   rollbackVerified:false,deploymentEnabled:false,nativeVerified:false});
 }catch{return null}
}
