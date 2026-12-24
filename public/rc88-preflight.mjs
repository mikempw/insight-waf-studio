// Negative predictions only, from the strict Rust findings. No verdict table,
// declaration hashes, object names or archived cases are consulted here.
// Missing references are relative to the supplied baseline. A complete
// export may resolve them, so these predictions cannot authorize a change.
const groups=[
 ['Check the referenced object and partition in the baseline',[
  'UNRESOLVED','WIDEIP_POOL_REFERENCE','LINK_DATACENTER_REFERENCE','DNS_PARENT',
  'ASM_ACTION_REFERENCE','ASM_BINDING_REFERENCE','ASM_LOG_REFERENCE',
  'AFM_RULE_LIST_REFERENCE','AFM_POLICY_REFERENCE','ACCESS_POLICY_REFERENCE',
  'ACCESS_LOG_REFERENCE','AFM_SOURCE_LIST','DEVICE_GROUP_MEMBER']],
 ['Check the virtual server profiles and their required dependencies',[
  'PERSIST_FALLBACK','COOKIE_HTTP','HTTP2_TLS_COMPATIBILITY','FASTL4_CONFLICT',
  'ASM_WEBSECURITY','ASM_HTTP_REQUIRED','IRULE_HTTP_PROFILE','ACCESS_HTTP_REQUIRED',
  'ACCESS_PROFILE_BINDING','ASM_CONTROL_REQUIRED','POLICY_EMPTY']],
 ['Check pool member limits and monitors',[
  'NODE_MEMBER_MONITOR','WEIGHTED_MEMBER_LIMIT','WEIGHTED_NODE_LIMIT']],
 ['Check the address family, prefix and duplicate addresses',[
  'ADDRESS_CONFLICT','SELF_ADDRESS','SOURCE_PREFIX']],
 ['Check the object properties and required values',[
  'WEBTOP_TYPE','WEBTOP_PROPERTY','LDAP_ADMIN_PASSWORD','LDAP_POOL_SELECTION','AVR_OFFBOX_TARGET',
  'ANALYTICS_TCP_PORT','AFM_LIST_FORMAT','LINK_DATACENTER','LINK_ROUTER_ADDRESSES',
  'URL_SCHEDULE_OBJECT','URL_CATEGORY_DISPLAY_NAME']]
];
function property(finding,lines){
 // Handle only simple one-line candidate objects. Do not guess what an
 // unknown field means, or treat all opaque objects as rejected.
 const {code,line,object,source}=finding;
 if(source!=='candidate'||!Number.isSafeInteger(line)||line<1)return null;
 const s=lines[line-1]?.trim();
 if(!s?.startsWith(object+' { ')||!s.endsWith(' }')||/["'#;\\]/.test(s))return null;
 if(code==='OPAQUE'&&/^ltm profile web-security \/Common\/[\w.-]+ \{ defaults-from \/Common\/websecurity \}$/.test(s))
  return 'Check for an existing default web security profile before creating another';
 if(!object.startsWith('ltm pool '))return null;
 if(code==='MEMBER_FIELDS'){
  const limits=s.matchAll(/ connection-limit (-?\d+) /g);
  if([...limits].some(m=>Number(m[1])<0||Number(m[1])>4294967295))
   return 'Use a connection limit from 0 through 4294967295';
  const values={state:['user-up','user-down','up','down'],
   session:['user-enabled','user-disabled','monitor-enabled','monitor-disabled']};
  for(const [,field,value] of s.matchAll(/ (state|session) ([a-z-]+)(?= )/g))
   if(!values[field].includes(value))return 'Check the pool member '+field+' against the supported values';
 }
 const mode=s.match(/ load-balancing-mode ([a-z-]+) /)?.[1];
 if(code==='UNMODELED_FIELD'&&mode&&
    !/^(round-robin|fastest-node|fastest-app-response|least-sessions|(observed|predictive|dynamic-ratio|ratio-least-connections|least-connections|ratio|weighted-least-connections)-(node|member))$/.test(mode))
  return 'Choose a supported load balancing method';
 return null;
}

export function preflight(tx,change){
 if(tx?.target_version!=='17.5.1.6'||tx.mode!=='merge'||tx.strict!==true||tx.status!=='REVIEW'||
    tx.native_verified!==false||typeof change!=='string'||!Array.isArray(tx.findings))return null;
 const codes=new Set(tx.findings.map(f=>f.code));
 const result=(prediction,code,action)=>Object.freeze({prediction,code,action,source:'MODEL_ONLY',
  blocked:true,eligible:false,nativeVerified:false,rollbackVerified:false,deploymentEnabled:false});
 for(const [action,checks] of groups){
  const code=checks.find(c=>codes.has(c));
  if(code)return result('REJECTION_RISK',code,action);
 }
 const lines=change.split('\n');
 for(const f of tx.findings){
  const action=property(f,lines);
  if(action)return result('REJECTION_RISK',f.code,action);
 }
 if(codes.has('MONITOR_TIMING')&&!codes.has('MONITOR_ZERO'))
  return result('WARNING_RISK','MONITOR_TIMING','Set a timeout longer than the monitor interval');
 if(codes.has('ACCESS_LOG_DEFAULT'))
  return result('WARNING_RISK','ACCESS_LOG_DEFAULT','Confirm the intended access logging profile');
 return null;
}
