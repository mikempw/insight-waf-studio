// These baselines describe a modeled lab profile, not an export of a VE.
export const replayProfile='asm,ltm';
export const replayConfig='sys global-settings { hostname lab.example.invalid }\nsys provision asm { level nominal }\nsys provision ltm { level nominal }\n';
export function modeledBaseline(modules){
 const requested=modules.split(',');
 const order=['afm','gtm','lc','apm','asm','avr','cgnat','dos','fps','pem','urldb','swg','ltm'];
 return 'sys global-settings { hostname lab.example.invalid }\n'+order.filter(m=>requested.includes(m))
  .map(m=>'sys provision '+m+' { level nominal }\n').join('');
}
export function generateMerge({kind,prefix,first,second,vip}){
 if(typeof prefix!=='string'||!/^[A-Za-z][A-Za-z0-9_-]{0,39}$/.test(prefix))
  throw Error('Use a name beginning with a letter and up to 40 letters, digits, underscores or hyphens.');
 const path='/Common/'+prefix;
 if(kind==='dns'||kind==='missing')
  return 'ltm profile dns '+path+'_dns { defaults-from /Common/'+(kind==='dns'?'dns':prefix+'_missing')+' }\n';
 if(kind!=='service'&&kind!=='node')throw Error('Select an LTM configuration.');
 const addresses=kind==='node'?[first]:[first,second,vip];
 for(const ip of addresses){
  if(typeof ip!=='string'||ip.split('.').length!==4||!ip.split('.').every(n=>/^(0|[1-9]\d{0,2})$/.test(n)&&Number(n)<256))
   throw Error('Use a valid IPv4 address in each address field.');
 }
 if(new Set(addresses).size!==addresses.length)throw Error('Use distinct addresses for the nodes and virtual server.');
 if(kind==='node')return 'ltm node '+path+'_node { address '+first+' }\n';
 const line=(suffix,address)=>'ltm node '+path+suffix+' { address '+address+' }\n';
 const member=(suffix,address)=>path+suffix+':8443 { address '+address+' }';
 return line('_a',first)+line('_b',second)+
  'ltm pool '+path+'_pool { members { '+member('_a',first)+' '+member('_b',second)+
  ' } monitor /Common/https load-balancing-mode round-robin }\n'+
  'ltm virtual '+path+'_service { destination /Common/'+vip+
  ':443 ip-protocol tcp pool '+path+'_pool profiles { /Common/tcp { } }   }\n';
}
const hash=async text=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(text))),
 v=>v.toString(16).padStart(2,'0')).join('');

export async function recordedMerge(baseline,proposal,profile,version,tx){
 if(version!=='17.5.1.6')return null;
 const {lookupMcpd,candidatesMcpd}=await import('./rc88-mcpd-index.mjs');
 const query={version,build:'0.0.25',proposalSha256:await hash(proposal)};
 const {forecast}=await import('./rc88-forecast.mjs');
 const bound={...query,modules:profile,baselineSha256:await hash(baseline)};
 const {pairedLookup}=await import('./rc88-paired.mjs');
 const {matrixLookup:fullLookup}=await import('./rc88-full-lookup.mjs');
 const ref=fullLookup(bound)||pairedLookup(bound)||lookupMcpd(bound),comparison=await forecast(bound,tx);
 if(comparison.source==='INVALID')return {comparison,match:false,eligible:false,blocked:true,
  message:'The local check could not be reconciled with this input. Check the findings and repeat the verification.'};
 if(comparison.source==='TEMPLATE')return {comparison,match:false,eligible:false,blocked:true,
  message:'This archive entry used temporary credentials. Only the template is available. Verify the final declaration separately.'};
 if(comparison.decision==='WARNING'){
  const recorded=comparison.source==='RECORDED_VE'&&comparison.reason==='RECORDED_WARNING'&&
   ref&&!ref.template&&!ref.conflict&&ref.strict==='REVIEW'&&!ref.rollback;
  const timing=recorded&&ref.native==='MONITOR_WARNING'&&ref.warnings.includes('MONITOR_TIMING');
  const logging=recorded&&ref.native==='APM_LOG_WARNING'&&ref.warnings.includes('ACCESS_LOG_DEFAULT');
  return {comparison,match:false,eligible:false,blocked:true,...(timing?{timingWarning:true}:{}),
   message:timing?'Monitor timing warning on TMOS '+ref.version+' build '+ref.build+' with '+ref.modules.toUpperCase()+
    '. The lab reported a timing adjustment. Check the configured or inherited interval and choose a longer timeout. No live check or deployment approval.':
    logging?'APM logging warning on TMOS '+ref.version+' build '+ref.build+' with '+ref.modules.toUpperCase()+
    '. The access profile omits its log setting. Choose an explicit setting and verify the destination. Logging and access behavior remain unverified.':
    'The lab recorded a warning. Review the original conditions in Qualification.'};
 }
 if(!ref?.exact){
  const related=candidatesMcpd(query).length;
  return {comparison,match:false,eligible:false,blocked:comparison.blocked,message:related?
   'The declaration appears in the lab archive, but the exact profile and replay baseline are unconfirmed. Use the offline findings for this input.':
   'No matching declaration in the recorded VE tests. This result is a model prediction only.'};
 }
 const blocked=comparison.blocked;
 const label={ACCEPTED:'Accepted by the lab VE',MCPD_REJECTED:'Rejected by MCPD',INPUT_REJECTED:'Input rejected',SYNTAX_REJECTED:'Syntax rejected'}[ref.native];
 return {comparison,match:true,eligible:false,blocked,record:ref,
  message:label+(ref.codes.length?' ('+ref.codes.join(', ')+')':'')+' on TMOS '+ref.version+' build '+ref.build+
   ' with '+ref.modules.toUpperCase()+'. Same declaration and modeled lab baseline.'+(ref.recordedAt?' Recorded '+ref.recordedAt.slice(0,10)+'.':'')+
   (ref.peerCodes&&ref.codes.join()!==ref.peerCodes.join()?
     ' The other VE rejected the same missing pool with '+ref.peerCodes.join(', ')+'. Restore the pool reference and verify again.':'')+
   (ref.earlierCodes?.length?' Earlier lab rejection code '+ref.earlierCodes.join(', ')+'.':'')+
   (ref.recheckedAt?' Rechecked '+ref.recheckedAt.slice(0,10)+' with the same outcome.'+
     (ref.repeatCodes.join()!==ref.codes.join()?' The repeat returned '+ref.repeatCodes.join(', ')+
      '. Both VEs accepted the corrected pool reference in case '+ref.correctionIndex+'.':''):'')+
   (ref.latestCheck?' Confirmed '+ref.latestCheck.at.slice(0,10)+'.'+
     (ref.latestCheck.correctionIndex!==null?' MCPD returned '+ref.latestCheck.codes.join(', ')+
      '. Both VEs accepted case '+ref.latestCheck.correctionIndex+' after the pool reference was corrected.':''):'')+
   ' No live check or deployment approval.'};
}
