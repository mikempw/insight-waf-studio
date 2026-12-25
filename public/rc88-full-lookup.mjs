import extended from './rc91-extended-data.mjs';
import remedies from './rc91-remedy-data.mjs';
import matrix from './rc91-matrix-data.mjs';
import data from './rc88-full-data.mjs';
import archive from './rc88-mcpd-index.mjs';

// Observations require the exact declaration, replay baseline, build and
// profile. Never apply a result to a customer's different baseline.
function lookupRecorded(query,current){
 const {version,build,worker,profiles,baselines}=data;
 const original=typeof query?.proposalSha256==='string'&&Object.hasOwn(data.lookup,query.proposalSha256);
 const supplement=current&&!original&&typeof query?.proposalSha256==='string'&&
  !Object.hasOwn(matrix.lookup,query.proposalSha256)&&
  [remedies,extended].find(index=>Object.hasOwn(index.lookup,query.proposalSha256));
 const source=original?data:supplement||matrix;
 if(supplement&&(!source.validationOnly||!source.unchanged||source.deploymentEnabled!==false||
   (source===extended&&source.activeStrictWorker!==matrix.activeStrictWorker)))return null;
 const {results,lookup}=source;
 if(source.version!==version||source.build!==build||source.worker!==worker||worker!==archive.engine||query?.version!==version||query.build!==build)return null;
 const {modules,proposalSha256,baselineSha256}=query;
 const profile=profiles.indexOf(modules);
 if(profile<0||source.profiles[profile]!==modules||source.baselines[profile]!==baselineSha256||baselines[profile]!==baselineSha256||typeof proposalSha256!=='string'||
    !Object.hasOwn(lookup,proposalSha256))return null;
 const entry=lookup[proposalSha256];
 const [template,native,codes,prior,findings,earlierCodes,conflict]=results[entry[1+profile]];
 const active=original&&current&&matrix.activeStrict?.[proposalSha256+'-'+profile];
 if(active?.[0]==='PASS'){
  // This overlay describes local inverse replay. It can only refine an
  // unambiguous original acceptance shared by both recorded profiles.
  if(prior!=='REVIEW'||native!=='ACCEPTED'||codes.length||template||conflict||
     !Array.isArray(active[1])||active[1].length||active.length!==2||
     !findings.includes('ROLLBACK_REQUIRED'))return null;
  const [peerTemplate,peer,peerCodes,peerStatus,peerFindings,,peerConflict]=results[entry[2-profile]];
  if(peerTemplate||peerConflict||peer!=='ACCEPTED'||peerCodes.length)return null;
  if(['ASM_ASSOCIATION,LTM_POLICY_SCOPE,ROLLBACK_REQUIRED',
      'ASM_LOG_REVIEW,ASM_ASSOCIATION,LTM_POLICY_SCOPE,ROLLBACK_REQUIRED',
      'ASM_DISABLED,LTM_POLICY_SCOPE,ROLLBACK_REQUIRED'].includes(findings.join(','))){
   // A matching forward acceptance on the APM peer supplies no ASM rollback evidence.
   if(modules!=='asm,ltm'||peerStatus!=='REVIEW'||JSON.stringify(peerFindings)!==JSON.stringify(findings)||
      matrix.activeStrict?.[proposalSha256+'-'+(1-profile)])return null;
  }else if(proposalSha256==='7b4a62440f0576db4258f4a736458543cf1fa613e287710f1793393476bf5c91'){
   // RC.88 part 5, row 151. Only APM could validate the URL filter and
   // its removal in a discarded batch. Preserve the original ASM review.
   if(entry[0]!==5||modules!=='apm,ltm'||profiles[1-profile]!=='asm,ltm'||
      peerStatus!=='REVIEW'||JSON.stringify(findings)!=='["OPAQUE","ROLLBACK_REQUIRED"]'||
      JSON.stringify(peerFindings)!==JSON.stringify(findings)||
      Object.hasOwn(matrix.activeStrict,proposalSha256+'-'+(1-profile)))return null;
  }else if(findings.includes('OPAQUE')){
   if(peerStatus!=='PASS')return null;
  }else{
   // Both original reviews must describe the same traffic concern.
   // Require independent inverse replay on each side before showing a
   // structural pass. The current report still owns the operational block.
   const peerActive=matrix.activeStrict?.[proposalSha256+'-'+(1-profile)];
   if(peerStatus!=='REVIEW'||JSON.stringify(peerFindings)!==JSON.stringify(findings)||
      !['MONITOR_ZERO','MONITOR_ZERO,MONITOR_TIMING','POOL_PRIORITY_CAPACITY','RATE_MASK_SCOPE']
       .includes(findings.slice(0,-1).join(','))||findings.at(-1)!=='ROLLBACK_REQUIRED'||
      !Array.isArray(peerActive)||peerActive.length!==2||peerActive[0]!=='PASS'||
      !Array.isArray(peerActive[1])||peerActive[1].length)return null;
  }
 }else if(active){
  const limit=prior==='REVIEW'&&native==='INPUT_REJECTED'&&!codes.length&&
   Array.isArray(active[1])&&active[1].includes('ROLLBACK_REQUIRED')&&
   (active[1].includes('MEMBER_CONNECTION_LIMIT')&&findings.includes('MEMBER_FIELDS')||
    active[1].includes('NODE_CONNECTION_LIMIT')&&findings.includes('WEIGHTED_NODE_LIMIT'));
  const list=prior==='REVIEW'&&native==='SYNTAX_REJECTED'&&!codes.length&&
   Array.isArray(active[1])&&active[1].includes('AFM_LIST_FORMAT')&&active[1].includes('ROLLBACK_REQUIRED')&&
   JSON.stringify(active[1])===JSON.stringify(findings);
  const diagnostic=prior==='REVIEW'&&!template&&!codes.length&&Array.isArray(active[1])&&
   active[1].includes('ROLLBACK_REQUIRED')&&(
    native==='INPUT_REJECTED'&&active[1].some(c=>['LINK_DATACENTER','LINK_ROUTER_ADDRESSES'].includes(c))||
    native==='SYNTAX_REJECTED'&&active[1].some(c=>['POOL_BALANCE_MODE','SOURCE_PREFIX','ADMIN_STATE_SYNTAX',
     'SSL_RENEGOTIATION','SELF_ADDRESS','WEBTOP_PROPERTY','ANALYTICS_TCP_ADDRESS','URL_SCHEDULE_OBJECT'].includes(c)));
  if(!['REVIEW','FAIL'].includes(prior)||active[0]!=='FAIL'||(!limit&&!list&&!diagnostic&&native!=='MCPD_REJECTED'))return null;
 }
 const [strict,warnings]=active||[prior,findings];
 const decision=template?'TEMPLATE':native==='ACCEPTED'?'ACCEPTED':native.endsWith('_REJECTED')?'REJECTED':
  native.endsWith('_WARNING')?'WARNING':'INCONCLUSIVE';
 const changed=original&&data.changes?.find(([id,m])=>id===proposalSha256&&m===modules);
 const repeat=original?data.rechecked?.[entry[0]]:null;
 const update=original?matrix.changes[proposalSha256+'-'+profile]:null;
 return Object.freeze({version,build,modules,proposalSha256,baselineSha256,template,native,decision,
  strict,rollback:strict==='PASS',warnings:Object.freeze([...warnings]),codes:Object.freeze([...codes]),
  recheckedAt:repeat?new Date(repeat).toISOString():null,
  repeatCodes:Object.freeze(changed?[changed[2]]:[...codes]),correctionIndex:changed?.[3]??null,
  earlierCodes:Object.freeze([...earlierCodes]),conflict,latestCheck:original?Object.freeze({at:new Date(matrix.times[entry[0]]).toISOString(),
   codes:Object.freeze(update?[update[0]]:[...codes]),correctionIndex:update?.[1]??null}):null,
  peerCodes:supplement?Object.freeze([...results[entry[2-profile]][2]]):null,
  recordedAt:new Date(source.times[entry[0]]).toISOString(),
  exact:!conflict&&['ACCEPTED','REJECTED'].includes(decision),eligible:false,engine:worker});
}

export function matrixLookup(query){
 return lookupRecorded(query,true);
}

// Reproducing the RC.88 blind prefix forecast requires the archive as it
// existed before these renamed declarations were tested. Historical reports
// and name comparisons keep using this restricted view.
export function fullLookup(query){
 return typeof query?.proposalSha256==='string'&&Object.hasOwn(data.lookup,query.proposalSha256)?
   lookupRecorded(query,false):null;
}
