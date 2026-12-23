// Scoped lookups only. A lab declaration can be syntactically acceptable
// while a component is unprovisioned. Never infer successful recovery.
import snapshot from './rc88-paired-data.mjs';
import index from './rc88-mcpd-index.mjs';
const profiles=['asm,ltm','apm,ltm'];
const recordedAt=new Date(snapshot.finished).toISOString();
const buildMatches=(query)=>query?.version===snapshot.version&&query.build===snapshot.build&&
 snapshot.worker===index.engine;
function describe(row){
 const [modules,proposalSha256,baselineSha256,template,native,codes,strict,warnings]=row;
 const decision=template?'TEMPLATE':native==='ACCEPTED'?'ACCEPTED':native.endsWith('_REJECTED')?'REJECTED':
  native.endsWith('_WARNING')?'WARNING':'INCONCLUSIVE';
 return Object.freeze({modules,proposalSha256,baselineSha256,template,native,decision,codes:Object.freeze([...codes]),
  strict,rollback:strict==='PASS',warnings:Object.freeze([...warnings]),version:snapshot.version,build:snapshot.build,
  engine:snapshot.worker,recordedAt,exact:decision==='ACCEPTED'||decision==='REJECTED',eligible:false});
}
export function pairedLookup(query){
 if(!buildMatches(query))return null;
 const hits=snapshot.rows.filter(([m,h,b])=>m===query.modules&&h===query.proposalSha256&&b===query.baselineSha256);
 return hits.length===1?describe(hits[0]):null;
}
export function pairedHistory(proposalSha256,original){
 if(!buildMatches(original))return null;
 const results=profiles.map(profile=>{
  const rows=snapshot.rows.filter(([m,h])=>m===profile&&h===proposalSha256);
  if(rows.length!==1)return null;
  const {modules,template,native,codes,strict}=describe(rows[0]);
  return {modules,template,native,codes,strict,originalProfile:original.modules===profile};
 });
 return results.every(Boolean)?{recordedAt,results}:null;
}
