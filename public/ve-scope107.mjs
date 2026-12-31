// UI selection only. The controller independently validates command bytes,
// recorded evidence, current provisioning, preimages and rollback.
import {extendedOperation} from './extended-operations.mjs';
import {file107Entries,file107Proposal,pairedFileFamilies} from './file-scope107.mjs';

export const ve107Profile=Object.freeze(['apm','asm','ltm']);
// Enabling this selection also requires paired evidence in the controller.
export const pairedAttachment107=true;
export const attachment107=Object.freeze({
 change:'modify ltm virtual /Common/qa_vip rules { /Common/qa_rule }',
 undo:'modify ltm virtual /Common/qa_vip rules none'
});
export const ve107Requirement='Requires a standalone BIG-IP on TMOS 17.5.1.6 build 0.0.25 with only APM, ASM and LTM at nominal level.';
export const file107Module=family=>family==='lsn'||family==='napt'?'cgnat':family==='fps'?'fps':family==='request'?'apm':null;
const linkProfile=Object.freeze(['gtm','ltm']);
export function file107Profile(family){
 if(family==='link'||family==='udp')return linkProfile;
 if(family==='waft')return ['asm','ltm'];
 const module=file107Module(family);
 return module?[module,'ltm']:null;
}
const fileRequirement='Requires a standalone BIG-IP on TMOS 17.5.1.6 build 0.0.25 with only ASM and LTM or only APM and LTM at nominal level. All other modules must be unprovisioned.';
export function ve107Levels(levels,form){
 if(!(levels instanceof Map))return false;
 if(!levels.size)return true;
 const nominal=profile=>profile.every(id=>levels.get(id)==='nominal')&&
  [...levels].every(([id,level])=>profile.includes(id)||level==='none');
 const required=file107Profile(form?.family);
 if(['udp','link'].includes(form?.family)&&levels.get('lc')!=='none')return false;
 if(required)return nominal(required);
 if(form?.merge||form?.family==='attach')return nominal(['asm','ltm'])||nominal(['apm','ltm']);
 return nominal(ve107Profile);
}

function row(module,task,object,value){
 return Object.freeze({ve107:true,module,task,object,value});
}
const forms=[];
function define(family,rows,commands,undo,scope){
 const change=commands.join('\n');
 const separate=!['filter','bot'].includes(family);
 forms.push(Object.freeze({family,rows:Object.freeze(rows),commands:Object.freeze(commands),change,undo,scope,separate}));
}
define('cache',[row('ltm-dns','Cache','/Common/studio_cache','Regional')],
 ['create ltm dns cache transparent /Common/studio_cache description Regional'],
 'delete ltm dns cache transparent /Common/studio_cache',
 'Creates a detached transparent DNS cache. DNS answers and traffic behavior were not tested.');
define('resolver',[row('ltm-dns','Resolver','/Common/studio_resolver','Regional')],
 ['create ltm dns cache resolver /Common/studio_resolver description Regional'],
 'delete ltm dns cache resolver /Common/studio_resolver',
 'Creates a detached resolver cache in route domain 0. It does not change system DNS servers.');
define('app',[row('app','Application service','/Common/qa_app','none')],
 ['create sys application service /Common/qa_app template none'],
 'delete sys application service /Common/qa_app.app/qa_app',
 'Creates an empty application service and its folder. Recovery targets the nested service. No template runs.');
for(const [module,task] of [['afm','DoS profile'],['security','DoS protection']]){
 define('dos',[row(module,task,'/Common/qa_dos','qa')],
  ['create security dos profile /Common/qa_dos description qa'],
  'delete security dos profile /Common/qa_dos',
  'Both DoS tasks create the same detached profile once. No listener binding, threshold or mitigation is included.');
}
define('linked',[row('apm','Access policy','/Common/qa_access','access-policy'),
 row('apm','Access profile','/Common/qa_ap','/Common/qa_access')],
 ['create apm policy access-policy /Common/qa_access type access-policy',
  'create apm profile access /Common/qa_ap access-policy /Common/qa_access log-settings add { /Common/default-log-setting }'],
 'delete apm profile access /Common/qa_ap\ndelete apm policy access-policy /Common/qa_access',
 'Adds the policy and profile together using the default log setting. Recovery removes the profile first. Sign-in and session behavior were not tested.');
define('filter',[row('swg','URL filter','/Common/qa_filter','qa')],
 ['create apm url-filter /Common/qa_filter description qa'],
 'delete apm url-filter /Common/qa_filter',
 'Creates a detached APM URL filter. No SWG provisioning, access policy binding or URL filtering is included.');
define('bot',[row('security','Bot defense','/Common/qa_bot','disabled')],
 ['create security bot-defense profile /Common/qa_bot api-access-strict-mitigation disabled'],
 'delete security bot-defense profile /Common/qa_bot',
 'Creates a detached profile with strict API mitigation disabled. The comparison below stays separate. This action does not change a listener or apply comparison settings.');

export const pairedUdp107=false;
export const pairedWaft107=true;
export const udp107=Object.freeze({
 change:'create gtm listener /Common/studio_dns_udp address 192.0.2.53 port 53 ip-protocol udp profiles add { /Common/dns { } /Common/udp { } } vlans add { /Common/studio_client } vlans-enabled',
 undo:'delete gtm listener /Common/studio_dns_udp'
});
export const waft107=Object.freeze({change:'create asm policy /Common/qa_guard active policy-type security blocking-mode disabled policy-builder disabled encoding utf-8',undo:'delete asm policy /Common/qa_guard'});
if(pairedUdp107)forms.push(Object.freeze({
 family:'udp',...udp107,commands:Object.freeze([udp107.change]),separate:true,
 rows:Object.freeze([Object.freeze({...row('gtm','DNS listener','/Common/studio_dns_udp','/Common/studio_client'),address:'192.0.2.53'})]),
 requirement:'Requires a standalone BIG-IP on TMOS 17.5.1.6 build 0.0.25 with only GTM and LTM nominal and LC unprovisioned. Use one empty /Common/studio_client VLAN without interfaces. Start with no self IPs, nodes, pools, virtual servers or listeners.',
 scope:'Create one UDP listener at 192.0.2.53 on port 53. BIG-IP generates a virtual server and virtual address. Rollback removes the listener and its generated objects and keeps the existing VLAN. Studio requires the saved GTM file to remain unchanged. The separate lab service uses different addresses.'
}));
if(pairedWaft107)forms.push(Object.freeze({
 family:'waft',...waft107,commands:Object.freeze([waft107.change]),separate:true,
 rows:Object.freeze([row('asm','WAF policy','/Common/qa_guard','disabled')]),
 requirement:'Requires an isolated standalone BIG-IP on TMOS 17.5.1.6 build 0.0.25 with only ASM and LTM nominal, no existing policies and no data services.',
 scope:'Create a new, unattached policy in transparent mode. The controller checks identity and enforcement mode. Rollback removes only the new policy. This example does not publish your draft or test traffic.'
}));
if(pairedAttachment107)forms.push(Object.freeze({
 family:'attach',...attachment107,commands:Object.freeze([attachment107.change]),
 rows:Object.freeze([row('irules','Rule attachment','/Common/qa_vip','/Common/qa_rule')]),
 requirement:fileRequirement,separate:false,
 scope:'Attach the existing return-only HTTP_REQUEST iRule /Common/qa_rule to /Common/qa_vip. The listener must have no rules. It must use HTTP and TCP on 198.18.77.3 port 80, source 198.18.77.0/29, pool /Common/qa_origin, automap and VLAN /Common/qa_client. Rollback detaches the rule and keeps both objects.'
}));

// Two task labels refer to the same rule. Neither the dispatch token nor
// configuration file bytes are commands for the TMSH batch compiler.
for(const entry of file107Entries){
 if(!pairedFileFamilies.includes(entry.family))continue;
 const module=file107Module(entry.family);
 const requirement=entry.family==='link'?'Requires a standalone BIG-IP on TMOS 17.5.1.6 build 0.0.25 with only GTM and LTM at nominal level. LC must be unprovisioned (level none).':
  module?'Requires a standalone BIG-IP on TMOS 17.5.1.6 build 0.0.25 with only '+module.toUpperCase()+' and LTM at nominal level.':fileRequirement;
 for(const choice of entry.choices)forms.push(Object.freeze({...entry,change:entry.id,
  requirement,rows:Object.freeze([choice]),commands:Object.freeze([])}));
}

export function ve107Form(module,task){
 return forms.find(form=>form.rows.some(r=>r.module===module&&r.task===task))??null;
}
export const ve107Command=change=>forms.find(form=>form.change===change)??null;

// An editable preview with identical example values is still a preview.
// Require an explicit choice of the fixed proposal and canonical row order.
export function ve107Proposal(rows){
 if(!Array.isArray(rows)||rows.length<1||rows.length>2)return null;
 if(Object.hasOwn(rows[0]??{},'file107')){
  const file=file107Proposal(rows);
  return file?ve107Form(rows[0].module,rows[0].task):null;
 }
 const form=ve107Form(rows[0]?.module,rows[0]?.task);
 if(!form||form.merge||rows.length!==form.rows.length)return null;
 for(const [i,expected] of form.rows.entries()){
  const input=rows[i];
  if(!input||Object.getPrototypeOf(input)!==Object.prototype||
    Reflect.ownKeys(input).length!==Object.keys(expected).length||
    !Object.keys(expected).every(k=>Object.getOwnPropertyDescriptor(input,k)?.value===expected[k]))return null;
  if(!['bot','waft'].includes(form.family)){
   const op=extendedOperation(expected.module,expected.task);
   if(!op||op.compile(expected)!==form.commands[i])return null;
  }
 }
 return form;
}
