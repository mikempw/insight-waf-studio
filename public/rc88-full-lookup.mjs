import data from './rc88-full-data.mjs';
import archive from './rc88-mcpd-index.mjs';

// Observations require the exact declaration, replay baseline, build and
// profile. Never apply a result to a customer's different baseline.
export function fullLookup(query){
 const {version,build,worker,profiles,baselines,times,results,lookup}=data;
 if(worker!==archive.engine||query?.version!==version||query.build!==build)return null;
 const {modules,proposalSha256,baselineSha256}=query;
 const profile=profiles.indexOf(modules);
 if(profile<0||baselines[profile]!==baselineSha256||typeof proposalSha256!=='string'||
    !Object.hasOwn(lookup,proposalSha256))return null;
 const entry=lookup[proposalSha256];
 const [template,native,codes,strict,warnings,earlierCodes,conflict]=results[entry[1+profile]];
 const decision=template?'TEMPLATE':native==='ACCEPTED'?'ACCEPTED':native.endsWith('_REJECTED')?'REJECTED':
  native.endsWith('_WARNING')?'WARNING':'INCONCLUSIVE';
 const changed=data.changes?.find(([id,m])=>id===proposalSha256&&m===modules);
 const repeat=data.rechecked?.[entry[0]];
 return Object.freeze({version,build,modules,proposalSha256,baselineSha256,template,native,decision,
  strict,rollback:strict==='PASS',warnings:Object.freeze([...warnings]),codes:Object.freeze([...codes]),
  recheckedAt:repeat?new Date(repeat).toISOString():null,
  repeatCodes:Object.freeze(changed?[changed[2]]:[...codes]),correctionIndex:changed?.[3]??null,
  earlierCodes:Object.freeze([...earlierCodes]),conflict,recordedAt:new Date(times[entry[0]]).toISOString(),
  exact:!conflict&&['ACCEPTED','REJECTED'].includes(decision),eligible:false,engine:worker});
}
