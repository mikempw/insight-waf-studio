// Browser-only planning checks for TMOS 17.5.1.6. All inputs, including
// resource figures, peer state and observations, are user-supplied. Never
// issue a command or turn an offline comparison into a device receipt.
const check=(ok,message)=>{if(!ok)throw Error(message)};
const record=x=>x!==null&&typeof x==='object'&&Object.getPrototypeOf(x)===Object.prototype;
function fields(x,keys){
 const names=keys.split(' ');
 check(record(x)&&Reflect.ownKeys(x).length===names.length&&names.every(k=>Object.hasOwn(x,k)),
  'Use exactly the fields in the example, without credentials or commands.');
}
function flags(obj,keys){
 check(keys.split(' ').every(k=>typeof obj[k]==='boolean'),'Use true or false for each state flag.');
}
const number=x=>Number.isSafeInteger(x)&&x>=0;
const name=x=>typeof x==='string'&&/^[a-zA-Z][a-zA-Z0-9_.-]{0,62}$/.test(x);
const path=x=>typeof x==='string'&&x.startsWith('/Common/')&&name(x.slice(8));
function freeze(value){
 if(value&&typeof value==='object'){
  Object.values(value).forEach(freeze);
  Object.freeze(value);
 }
 return value;
}
function task(module,task,example,assess){
 return Object.freeze({module,task,example:freeze(example),review(input){
  const changes=[],blockers=[],warnings=[],restore=[];
  assess(input,{changes,blockers,warnings,restore});
  return {module,task,status:blockers.length?'BLOCK':'REVIEW',changes,blockers,warnings,restore,
   nativeVerified:false,rollbackVerified:false,productionApproved:false,deploymentEnabled:false};
 }});
}

const modules=['ltm','asm','afm','apm','avr','cgnat','dos','fps','gtm','ilx','lc','pem','sslo','swg','urldb'];
function levels(map){
 check(record(map)&&Object.keys(map).length>0&&Object.entries(map).every(([id,level])=>
  modules.includes(id)&&['none','minimum','nominal','dedicated'].includes(level)),
  'Use supported VE module names and explicit none, minimum, nominal or dedicated levels.');
}
const provisioning=task('sys','Provisioning',{
 current:{ltm:'nominal',asm:'nominal',afm:'none'},requested:{afm:'nominal'},
 licensed:['ltm','asm','afm'],inUse:['ltm','asm'],availableMiB:32000,requiredMiB:28000,
 restartWindow:true,recoveryPoint:true
},(p,{changes,blockers,warnings,restore})=>{
 fields(p,'current requested licensed inUse availableMiB requiredMiB restartWindow recoveryPoint');
 levels(p.current);levels(p.requested);
 flags(p,'restartWindow recoveryPoint');
 for(const entries of [p.licensed,p.inUse])check(Array.isArray(entries)&&entries.length<=modules.length&&
  new Set(entries).size===entries.length&&entries.every(m=>modules.includes(m)),'Use distinct VE module IDs.');
 check([p.availableMiB,p.requiredMiB].every(v=>v===null||number(v)),'Use whole MiB or null for unknown capacity.');
 const next={...p.current,...p.requested};
 const requests=Object.entries(p.requested);
 const exclusive=['swg','urldb'];
 if(p.requested.apm==='none'&&p.current.apm!=='none'&&!Object.hasOwn(p.current,'swg'))
  blockers.push('Read the original SWG level before removing APM. An absent stanza does not establish none.');
 if(exclusive.some(id=>Object.hasOwn(p.requested,id))){
  if(!exclusive.every(id=>Object.hasOwn(p.current,id)))
   blockers.push('Read the original SWG and URLDB levels before switching. An absent stanza does not establish none.');
  // Remove SWG before APM or URLDB changes. Enable it last so reversing
  // this order also preserves the APM dependency and mutual exclusion.
  const order=([id,level])=>level==='none'?(id==='swg'?0:1):(id==='swg'?3:2);
  requests.sort((a,b)=>order(a)-order(b));
 }
 for(const [id,level] of requests){
  const before=p.current[id];
  if(before===undefined){blockers.push('Read the original '+id+' level. An absent stanza does not establish none.');continue}
  if(level===before)continue;
  changes.push(id+' from '+before+' to '+level);
  restore.unshift('Restore '+id+' to '+before+' and check its original stanza.');
  if(!p.licensed.includes(id))blockers.push('Confirm the '+id+' entitlement before '+(level==='none'?'removal so recovery can restore the module.':'provisioning.'));
  if(level==='dedicated'||before==='dedicated')blockers.push('Dedicated allocation changes require a separate resource review.');
 }
 if(p.current.cgnat==='none'&&p.requested.cgnat==='nominal'){
  warnings.push('On TMOS 17.5.1.6, CGNAT reported REBOOT REQUIRED even after configuration, license and provisioning were ready. Check the active console and the saved levels after restart.');
  restore.push('Returning CGNAT to none left an empty sys provision cgnat { } stanza in the lab. If it was absent before the change, restore the original baseline and compare both running and saved files.');
 }
 if((p.current.gtm==='none'&&next.gtm==='nominal'&&p.current.apm==='nominal'&&next.apm==='none')||
    (p.current.gtm==='nominal'&&next.gtm==='none'&&p.current.apm==='none'&&next.apm==='nominal')){
  warnings.push('On one TMOS 17.5.1.6 lab copy, reversing the switch showed APM and LTM as ready. After restart the copy ran GTM and LTM again.');
  restore.push('Check the active module levels again after restart. Compare the complete running configuration, including any empty sys provision gtm { } entry, and the saved files with the recovery point.');
  blockers.push('The APM and GTM switch has no confirmed restart recovery. Matching levels before restart and matching configuration files alone cannot establish rollback.');
 }
 if(!changes.length)blockers.push('No confirmed level change. Omit redundant provisioning.');
 for(const id of p.inUse){
  if(!p.current[id]||p.current[id]==='none'||next[id]==='none')
   blockers.push('Resolve existing '+id+' consumers before changing module availability.');
 }
 if(!next.ltm||next.ltm==='none')blockers.push('This VE review requires LTM to remain provisioned.');
 const states=[p.current,next];
 if(states.some(s=>s.swg&&s.swg!=='none'&&(!s.apm||s.apm==='none')))
  blockers.push('Check the APM dependency for SWG in the original and proposed allocations.');
 if(states.some(s=>exclusive.every(id=>s[id]&&s[id]!=='none')))
  blockers.push('TMOS 17.5.1.6 rejected simultaneous SWG and URLDB provisioning (01071ad3). Review the allocation.');
 if(!p.availableMiB||!p.requiredMiB)blockers.push('Supply the target filesystem capacity and the required allocation in MiB.');
 else if(p.availableMiB<p.requiredMiB)blockers.push('The reported filesystem capacity is short by '+(p.requiredMiB-p.availableMiB)+' MiB.');
 if(!p.restartWindow||!p.recoveryPoint)blockers.push('Reserve a restart window and a recoverable appliance baseline.');
 warnings.push('Capacity arithmetic cannot verify licensing, memory or module startup. RC.94 validated and discarded its combinations.');
 restore.push('Compare running and saved configuration after restart. Use the baseline if first use leaves a new stanza.');
});

function ip(value){
 check(typeof value==='string'&&value.length<=15,'Enter a canonical IPv4 address.');
 const octets=value.split('.');
 check(octets.length===4&&octets.every(v=>/^(?:0|[1-9]\d{0,2})$/.test(v)&&+v<=255)&&
  +octets[0]>0&&+octets[0]<224&&+octets[0]!==127&&!(+octets[0]===169&&+octets[1]===254),
  'Use a unicast IPv4 address without a route domain or leading zeroes.');
 return octets.reduce((n,v)=>n*256+Number(v),0);
}
function managementPath(endpoint,controller,which,blockers){
 fields(endpoint,'address gateway');
 check(typeof endpoint.address==='string'&&endpoint.address.length<=18,'Use an IPv4 management address with a prefix.');
 const parts=endpoint.address.split('/');
 check(parts.length===2&&/^(?:[1-9]|[12]\d|30)$/.test(parts[1]),'Use a static IPv4 prefix from /1 to /30.');
 const host=ip(parts[0]),width=2**(32-Number(parts[1])),network=Math.floor(host/width)*width;
 const local=n=>n>network&&n<network+width-1;
 if(!local(host)||host===controller)blockers.push(which+' management address must be a usable host distinct from the controller.');
 if(endpoint.gateway===null){
  if(!local(controller))blockers.push(which+' management network has no modeled return route to the controller.');
 }else{
  const gateway=ip(endpoint.gateway);
  if(!local(gateway)||gateway===host)blockers.push(which+' gateway must be a different host on the management subnet.');
 }
 if(controller===network||controller===network+width-1)blockers.push(which+' network places the controller at a subnet boundary.');
 return parts[0];
}
const management=task('sys','Management settings',{
 current:{address:'192.0.2.10/24',gateway:'192.0.2.1'},proposed:{address:'192.0.2.11/24',gateway:'192.0.2.1'},
 controller:'198.51.100.20',reserved:['192.0.2.12'],consoleReady:true,addressChecked:true
},(p,{changes,blockers,warnings,restore})=>{
 fields(p,'current proposed controller reserved consoleReady addressChecked');
 flags(p,'consoleReady addressChecked');
 const client=ip(p.controller);
 const old=managementPath(p.current,client,'Original',blockers);
 const next=managementPath(p.proposed,client,'Proposed',blockers);
 if(next===p.current.gateway)blockers.push('Keep the original gateway available. Choose a different management address.');
 if(p.proposed.gateway===old)blockers.push('Keep the original management address available for recovery. Choose a different gateway.');
 check(Array.isArray(p.reserved)&&p.reserved.length<=256,'List up to 256 reserved IPv4 addresses.');
 for(const address of p.reserved)ip(address);
 if(p.reserved.includes(next)||!p.addressChecked)blockers.push('Confirm the proposed address is unoccupied and outside the reserved list.');
 if(!p.consoleReady)blockers.push('Verify a recovery console that remains available after management access changes.');
 for(const field of ['address','gateway'])if(p.current[field]!==p.proposed[field])
  changes.push('Management '+field+' from '+(p.current[field]??'none')+' to '+(p.proposed[field]??'none'));
 if(!changes.length)blockers.push('The static management settings are unchanged.');
 warnings.push('Only static IPv4 and one default gateway are modeled. Verify routes, firewall rules and controller access separately.');
 restore.push('Keep console access and the original management route available.',
  'Restore '+p.current.address+' with gateway '+(p.current.gateway??'none')+' and reconnect the controller to '+old+'.');
});

function pair(p,blockers){
 check(path(p.group)&&name(p.source)&&name(p.target)&&p.source.toLowerCase()!==p.target.toLowerCase(),
  'Use a /Common/ group and two distinct peer names.');
 flags(p,'trusted connected bothBackedUp');
 if(!p.trusted||!p.connected)blockers.push('Confirm peer trust and communication before changing the pair.');
 if(!p.bothBackedUp)blockers.push('Preserve a separate recovery point for each peer.');
}
const peers={group:'/Common/service_pair',source:'ve-a',target:'ve-b',trusted:true,connected:true,bothBackedUp:true};
const peerKeys='group source target trusted connected bothBackedUp';
const sync=task('cm','Config sync',{
 ...peers,groupType:'sync-failover',manual:true,sourceAuthoritative:true,
 sourceState:'pending',targetState:'clean',bothSaved:true
},(p,{changes,blockers,warnings,restore})=>{
 fields(p,peerKeys+' groupType manual sourceAuthoritative sourceState targetState bothSaved');
 pair(p,blockers);
 flags(p,'manual sourceAuthoritative bothSaved');
 check(['sync-only','sync-failover'].includes(p.groupType)&&[p.sourceState,p.targetState].every(state=>
  ['clean','pending','conflict','unknown'].includes(state)),'Use a supported device group and explicit peer change states.');
 if(!p.manual)blockers.push('This direction check is limited to manual sync groups.');
 if(/^\/Common\/(device_trust_group|datasync-global-dg)$/i.test(p.group))
  blockers.push('Select a manual configuration group. A protected system group cannot be reviewed for this transfer.');
 if(!p.sourceAuthoritative||p.sourceState!=='pending')blockers.push('Identify a single authoritative source with pending changes.');
 if(p.targetState!=='clean')blockers.push('Compare and reconcile the target changes before synchronizing.');
 if(!p.bothSaved)blockers.push('Compare running and saved state on both peers before sync.');
 changes.push('Sync '+p.group+' from '+p.source+' to '+p.target+'.');
 warnings.push('Peer change states are supplied by the operator. Compare the actual synchronized objects before transfer.');
 restore.push('Record each peer’s saved and running configuration, trust identity and current sync state.',
  'Recover both baselines separately. A reverse sync can overwrite the only correct copy.',
  'Compare both inventories and verify sync status and traffic ownership.');
});

const failover=task('cm','Failover',{
 ...peers,group:'/Common/traffic-group-1',inSync:true,sourceRole:'active',targetRole:'standby',
 mirroring:'off',requireContinuity:false,maxFailedRequests:2,measurement:null
},(p,{changes,blockers,warnings,restore})=>{
 fields(p,peerKeys+' inSync sourceRole targetRole mirroring requireContinuity maxFailedRequests measurement');
 pair(p,blockers);
 flags(p,'inSync requireContinuity');
 const role=value=>['active','standby','unknown'].includes(value);
 check(role(p.sourceRole)&&role(p.targetRole)&&['off','unavailable','connected'].includes(p.mirroring)&&
  (p.maxFailedRequests===null||number(p.maxFailedRequests)),'Specify peer roles, mirror status and an optional failure budget.');
 if(!p.inSync||p.sourceRole!=='active'||p.targetRole!=='standby')
  blockers.push('Require an in-sync pair with the source active and the target on standby.');
 if(p.group.toLowerCase()==='/common/traffic-group-local-only')
  blockers.push('Select a floating traffic group. Local-only traffic stays on its device.');
 if(p.mirroring==='unavailable'||p.requireContinuity&&p.mirroring!=='connected')
  blockers.push('Confirm connected mirror channels before relying on session continuity.');
 if(p.mirroring==='off')warnings.push('Unmirrored clients may need to reconnect when traffic moves.');
 changes.push('Move '+p.group+' from '+p.source+' to '+p.target+'.');
 const m=p.measurement;
 if(m===null)warnings.push('No traffic or post-handoff election measurements were supplied.');
 else{
  fields(m,'newRequests failures wrongBackend recovered sessionSurvived sourceRole targetRole');
  flags(m,'wrongBackend recovered sessionSurvived');
  check(number(m.newRequests)&&m.newRequests>0&&number(m.failures)&&m.failures<=m.newRequests&&
   role(m.sourceRole)&&role(m.targetRole),'Use consistent request counts and observed peer roles.');
  if(m.sourceRole!=='standby'||m.targetRole!=='active')blockers.push('The post-handoff election is unsettled or ownership did not move.');
  if(m.wrongBackend)blockers.push('A response reached the wrong backend. Check pool selection and configuration on both peers.');
  if(!m.recovered||m.failures===m.newRequests)blockers.push('Successful service recovery was not demonstrated.');
  else if(p.maxFailedRequests!==null&&m.failures>p.maxFailedRequests)blockers.push('The new-request failure budget was exceeded.');
  else if(m.failures)warnings.push(m.failures+' new request'+(m.failures===1?'':'s')+' failed before recovery. Counts do not measure outage duration.');
  if(!m.sessionSurvived&&(p.mirroring==='connected'||p.requireContinuity))
   blockers.push('An established connection failed to survive the requested handoff.');
 }
 restore.push('Preserve both configurations and record the original owner of '+p.group+'.',
  'Confirm peer health and sync before returning ownership to '+p.source+'. Verify one active owner and probe new and established sessions.');
});

export const reviews=Object.freeze([provisioning,management,sync,failover]);
