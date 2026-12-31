// Compare typed planning fields only. The 1.06 correction trials did not
// accept a forward transaction for any of these four tasks. Every plan needs
// a separate device check, including the references in its restore state.
const check=(ok,message)=>{if(!ok)throw Error(message)};
function fields(value,keys){
 check(value&&typeof value==='object'&&[Object.prototype,null].includes(Object.getPrototypeOf(value))&&
  Reflect.ownKeys(value).length===keys.length&&keys.every(k=>Object.hasOwn(value,k)),
  'Use exactly the fields in the example. Never enter credentials or configuration exports.');
}
function freeze(value){
 if(value&&typeof value==='object'){
  for(const v of Object.values(value))freeze(v);
  Object.freeze(value);
 }
 return value;
}
function path(value){
 check(typeof value==='string'&&/^\/Common\/[A-Za-z][A-Za-z0-9_-]{0,62}$/.test(value),
  'Enter a /Common/ object name starting with a letter.');
}
function ipv4(ip){
 if(typeof ip!=='string'||ip.length>15)return false;
 const values=ip.split('.');
 if(values.length!==4||!values.every(v=>/^(0|[1-9]\d{0,2})$/.test(v)&&Number(v)<256))return false;
 const [a,b]=values.map(Number);
 return a>0&&a<224&&a!==127&&!(a===169&&b===254);
}
function choice(value,values){
 check(values.includes(value),'Choose one of '+values.join(', ')+'.');
}
function entry({module,task,fixture,evidence,followup,modules,inventory,signals,object,before,after,inspect,recovery}){
 const example=freeze({object,provisioned:modules,inventory,signals,before,after,
  restore:{originalAvailable:true,dependenciesPreserved:true}});
 function review(input){
  const changes=[],restore=[],blockers=[],warnings=[evidence];
  if(followup)warnings.push(followup);
  fields(input,Object.keys(example));
  path(input.object);
  fields(input.signals,Object.keys(signals));
  fields(input.restore,['originalAvailable','dependenciesPreserved']);
  for(const flag of [...Object.values(input.signals),...Object.values(input.restore)])
   check(typeof flag==='boolean','Use true or false for each state flag.');
  if(!input.restore.originalAvailable||!input.restore.dependenciesPreserved)
   blockers.push('Preserve the original configuration and its referenced objects before changing the plan.');
  const active=input.provisioned;
  check(Array.isArray(active)&&active.length<=16&&new Set(active).size===active.length,
   'List distinct provisioned modules.');
  for(const item of active)choice(item,['ltm','asm','apm','swg','urldb','afm','gtm','avr','dos','fps','pem','cgnat','sslo','ilx','lc']);
  for(const id of modules)if(!active.includes(id))blockers.push('Confirm '+id.toUpperCase()+' provisioning on this target.');
  if(active.includes('swg')&&active.includes('urldb'))blockers.push('Review SWG and URL database provisioning together. The recorded conflict was 01071ad3.');
  fields(input.inventory,Object.keys(inventory));
  for(const values of Object.values(input.inventory)){
   check(Array.isArray(values)&&values.length<=32,'Include at most 32 named dependencies in each list.');
   for(const value of values)path(value);
   check(new Set(values.map(v=>v.toLowerCase())).size===values.length,'Remove ambiguous duplicate references.');
  }
  for(const [state,phase] of [[input.before,'Original'],[input.after,'Proposed']]){
   fields(state,Object.keys(before));
   function needs(type,value){
    path(value);
    if(type==='parents'&&value.toLowerCase()===input.object.toLowerCase())
     blockers.push(phase+' configuration cannot inherit from itself.');
    if(!input.inventory[type].includes(value))blockers.push(phase+' configuration requires '+value+' in '+type+'.');
   }
   inspect(state,input.signals,needs,message=>blockers.push(phase+' configuration · '+message));
  }
  for(const field of Object.keys(before)){
   const a=input.before[field],b=input.after[field];
   if(a===b)continue;
   changes.push(field+' · '+a+' → '+b);
   restore.push('Restore '+field+' to '+a+' on '+input.object+' only if the current value still matches '+b+'.');
  }
  if(!changes.length)blockers.push('The proposed settings match the original. Choose a different value.');
  restore.push(recovery);
  warnings.push('Offline planning only. Confirm the current configuration, test representative requests and verify restoration on an isolated target.');
  return {module,task,status:blockers.length?'BLOCK':'REVIEW',changes,restore,warnings,blockers,
   recordedFixture:fixture,nativeVerified:false,rollbackVerified:false,productionApproved:false,deploymentEnabled:false};
 }
 return Object.freeze({module,task,example,review});
}

const aaa=entry({
 module:'apm',task:'AAA server',fixture:'access-ldap',modules:['apm','ltm'],object:'/Common/qa_directory',
 evidence:'The original LDAP command stopped during TMSH staging on both VEs. On APM + LTM, MCPD rejected both the address-only example and the direct server with pool use disabled (01071175:3).',
 followup:'Those examples lacked an administrator distinguished name (DN). In the 1.07 retest, adding only the DN led to 01071176:3 on APM + LTM. Both transactions stopped at staging on ASM + LTM. '+
  'Both VEs rejected the DN-only merge (01071176:3) and accepted the single-server declaration with a temporary bind value for merge validation only. No login, committed change or rollback was tested. '+
  'Verify the bind DN and protected credential on the device. Keep both out of this plan.',
 inventory:{accessProfiles:['/Common/portal']},signals:{bindConfigured:true,trustVerified:true,backupLoginAvailable:true},
 before:{accessProfile:'/Common/portal',address:'192.0.2.22',port:636,transport:'ldaps'},
 after:{accessProfile:'/Common/portal',address:'192.0.2.23',port:636,transport:'ldaps'},
 inspect(state,signals,needs,block){
  needs('accessProfiles',state.accessProfile);
  check(ipv4(state.address)&&Number.isSafeInteger(state.port)&&state.port>0&&state.port<=65535,
   'Use a unicast directory IPv4 address and a port between 1 and 65535.');
  choice(state.transport,['ldaps','starttls','unencrypted']);
  if(state.transport==='unencrypted'||!signals.trustVerified)block('Confirm a protected directory connection and trusted server identity.');
  if(!signals.bindConfigured)block('Confirm the LDAP administrator DN and protected bind credential on the device. Keep both out of this plan.');
  if(!signals.backupLoginAvailable)block('Confirm a separate recovery login before changing the directory.');
 },
 recovery:'Restore the original directory and profile binding. Retest allowed and denied logins and the recovery account.'
});

const request=entry({
 module:'apm',task:'Per-request policy',fixture:'per-request',modules:['apm','ltm'],object:'/Common/request_policy',
 evidence:'The original policy type stopped during TMSH staging on both VEs. The perflow and per-flow spellings also stopped during staging on APM + LTM. No MCPD verdict was available for those commands.',
 followup:'The 1.07 retest of per-request and four additional spellings stopped at staging on both VEs. APM + LTM reported invalid syntax. ASM + LTM reported unexpected syntax. Both VEs later accepted a file with type per-rq-policy and an explicit ending-reject agent during merge validation. Without that agent both returned 01020036:3. The only path leads to Reject. Leave the example unattached. Those validation-only checks did not exercise rollback, authentication or session behavior.',
 inventory:{accessProfiles:['/Common/portal'],subroutines:['/Common/basic_check','/Common/strict_check']},
 signals:{sessionPolicyPresent:true,denyBranchTested:true},
 before:{accessProfile:'/Common/portal',subroutine:'/Common/basic_check',fallback:'deny',timeout:'deny'},
 after:{accessProfile:'/Common/portal',subroutine:'/Common/strict_check',fallback:'deny',timeout:'deny'},
 inspect(state,signals,needs,block){
  needs('accessProfiles',state.accessProfile);needs('subroutines',state.subroutine);
  for(const key of ['fallback','timeout']){
   choice(state[key],['allow','deny']);
   if(state[key]!=='deny')block('Review the '+key+' branch. This comparison requires denial on failure.');
  }
  if(!signals.sessionPolicyPresent||!signals.denyBranchTested)block('Check the parent session policy and the denied request path.');
 },
 recovery:'Restore the prior subroutine and parent profile. Check an existing session, a new session, denied requests and timeouts.'
});

const gateway=entry({
 module:'swg',task:'Access profile',fixture:'swg-profile',modules:['apm','ltm','swg'],object:'/Common/qa_swg',
 evidence:'The explicit gateway profile stopped during TMSH staging on ASM + LTM. On APM + LTM, MCPD rejected the standalone profile (01071146:3) and the profile linked to an access policy and default log setting (01070734:3).',
 followup:'The linked profile returned a generic configuration error. The cause is unknown. Neither VE had SWG provisioned for these tests. Repeat the check in a lab with SWG provisioned and review the redacted diagnostic before changing settings.',
 inventory:{listeners:['/Common/proxy'],filters:['/Common/standard','/Common/restricted'],accessPolicies:['/Common/signin']},
 signals:{licensed:true,proxyReady:true,authenticationTested:true},
 before:{listener:'/Common/proxy',filter:'/Common/standard',accessPolicy:'/Common/signin'},
 after:{listener:'/Common/proxy',filter:'/Common/restricted',accessPolicy:'/Common/signin'},
 inspect(state,signals,needs,block){
  needs('listeners',state.listener);needs('filters',state.filter);needs('accessPolicies',state.accessPolicy);
  if(!signals.licensed||!signals.proxyReady)block('Confirm SWG licensing and the explicit proxy listener.');
  if(!signals.authenticationTested)block('Check authentication and unauthenticated rejection on the explicit proxy.');
 },
 recovery:'Restore the previous proxy binding, access policy and URL filter. Test authentication and allowed and blocked URL categories.'
});

const bot=entry({
 module:'security',task:'Bot defense',fixture:'bot-defense',modules:['asm','ltm'],object:'/Common/qa_bot',
 evidence:'MCPD rejected the balanced-parent example with 01020036:3 on ASM + LTM. TMSH stopped during staging on APM + LTM. Verify parent visibility separately.',
 followup:'Both test VEs restored a detached profile with strict API mitigation disabled. Rollback for a listener-bound change remains unverified. Test the parent, listener and client behavior before changing mitigation.',
 inventory:{listeners:['/Common/shop'],parents:['/Common/shop_base']},
 signals:{apiTrafficPresent:true,apiClientsTested:true,browserClientsTested:true},
 before:{listener:'/Common/shop',parent:'/Common/shop_base',strictApiMitigation:false},
 after:{listener:'/Common/shop',parent:'/Common/shop_base',strictApiMitigation:true},
 inspect(state,signals,needs,block){
  needs('listeners',state.listener);needs('parents',state.parent);
  check(typeof state.strictApiMitigation==='boolean','Use true or false for strict API mitigation.');
  if(!signals.browserClientsTested)block('Test legitimate browser requests and challenge handling.');
  if(state.strictApiMitigation&&signals.apiTrafficPresent&&!signals.apiClientsTested)
   block('Test expected API clients before using strict mitigation.');
 },
 recovery:'Restore the previous mitigation flag, parent and listener. Check legitimate browser and API requests and the prior enforcement behavior.'
});

export const reviews=Object.freeze([aaa,request,gateway,bot]);
