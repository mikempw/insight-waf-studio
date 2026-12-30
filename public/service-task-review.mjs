// User input is metadata only. Never accept a password, source code,
// archive, template body, variable value, device export or executable text.
import {taskEvidence} from './task-evidence.mjs';
const check=(ok,message)=>{if(!ok)throw Error(message)};
function fields(input,spec){
 const keys=spec.split(' ');
 check(input!==null&&typeof input==='object'&&Object.getPrototypeOf(input)===Object.prototype&&
  Reflect.ownKeys(input).length===keys.length&&keys.every(k=>Object.hasOwn(input,k)),
  'Use exactly the example fields. Keep all credentials, source code and configuration files out of this review.');
}
function flags(input,spec){
 check(spec.split(' ').every(k=>typeof input[k]==='boolean'),'Use true or false for each readiness flag.');
}
function label(s){
 check(typeof s==='string'&&/^[A-Za-z][A-Za-z0-9_-]{0,62}$/.test(s),'Use a short identifier beginning with a letter.');
}
function path(s){
 check(typeof s==='string'&&s.startsWith('/Common/'),'Use an explicit /Common/ object path.');
 label(s.slice(8));
}
function list(items,validate,identity=x=>x){
 check(Array.isArray(items)&&items.length<=32,'Provide a list of at most 32 items.');
 const seen=new Set();
 for(const item of items){
  validate(item);
  const key=identity(item).toLowerCase();
  check(!seen.has(key),'Each listed identifier must be unique.');
  seen.add(key);
 }
}
function version(text){
 check(typeof text==='string'&&/^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(text),'Use a four-part TMOS version.');
 return text.split('.').reduce((result,value)=>result*1000+Number(value),0);
}
function freeze(input){
 if(input&&typeof input==='object'){
  Object.values(input).forEach(freeze);
  Object.freeze(input);
 }
 return input;
}
function reviewTask(module,task,example,validate){
 const history=taskEvidence(module,task);
 return Object.freeze({module,task,example:freeze(example),review(input){
  const changes=[],blockers=[],warnings=[],restore=[];
  validate(input,{blockers,warnings,restore,changes});
  if(!changes.length)blockers.push('Change at least one supported setting.');
  if(history?.source)warnings.push(history.summary);
  return {module,task,status:blockers.length?'BLOCK':'REVIEW',changes,blockers,warnings,restore,
   nativeVerified:false,rollbackVerified:false,productionApproved:false,deploymentEnabled:false};
 }});
}
function compare(input,report,labels){
 const display=v=>Array.isArray(v)?v.join(', ')||'none':String(v);
 for(const [key,title] of Object.entries(labels)){
  const a=display(input.before[key]),b=display(input.after[key]);
  if(a===b)continue;
  report.changes.push(title+' from '+a+' to '+b+'.');
  report.restore.push('Restore '+title.toLowerCase()+' to '+a+'.');
 }
}

const user=reviewTask('auth','User role',{
 account:'service_owner',partitions:['Apps'],roles:['guest','operator'],recoveryAccount:'recovery_admin',
 recoveryAccessTested:true,before:{partition:'Apps',role:'guest'},after:{partition:'Apps',role:'operator'}
},(p,r)=>{
 fields(p,'account partitions roles recoveryAccount recoveryAccessTested before after');
 label(p.account);label(p.recoveryAccount);flags(p,'recoveryAccessTested');
 list(p.partitions,label);list(p.roles,label);
 if(!p.recoveryAccessTested||p.account.toLowerCase()===p.recoveryAccount.toLowerCase())
  r.blockers.push('Verify recovery access through a different account before changing permissions.');
 if(/^(root|admin)$/i.test(p.account))r.blockers.push('Built-in administrator changes are outside this single-partition review.');
 for(const row of [p.before,p.after]){
  fields(row,'partition role');label(row.partition);label(row.role);
  if(!p.partitions.includes(row.partition)||!p.roles.includes(row.role))r.blockers.push('Resolve the original and proposed roles and partitions in the inventory.');
  if(/^all-partitions$/i.test(row.partition)||/^admin$/i.test(row.role))r.blockers.push('Review global administrator access separately.');
 }
 // A separate partition change could temporarily grant the wrong role.
 if(p.before.partition!==p.after.partition&&p.before.role!==p.after.role){
  const grant=row=>row.role+' on '+row.partition;
  r.changes.push('Change one assignment from '+grant(p.before)+' to '+grant(p.after)+'.');
  r.restore.push('Replace '+grant(p.after)+' with '+grant(p.before)+' in one assignment change.');
 }else compare(p,r,{partition:'Partition',role:'Role'});
 r.warnings.push('Role names come from the supplied inventory. Verify effective permissions and session revocation separately.');
 r.restore.push('Preserve the full partition assignment and confirm that the original access works after a new sign-in.');
});

const types=['active-directory','ldap','local','radius','tacacs','cert-ldap','apm-auth'];
const provider=reviewTask('auth','Authentication provider',{
 available:['local','ldap'],tested:['local','ldap'],mapped:['ldap'],localRecoveryTested:true,
 before:{type:'local',fallback:false},after:{type:'ldap',fallback:true}
},(p,r)=>{
 fields(p,'available tested mapped localRecoveryTested before after');
 const type=v=>check(types.includes(v),'Choose a supported authentication source.');
 for(const set of [p.available,p.tested,p.mapped])list(set,type);
 flags(p,'localRecoveryTested');
 if(!p.localRecoveryTested)r.blockers.push('Verify a local recovery sign-in before switching providers.');
 for(const row of [p.before,p.after]){
  fields(row,'type fallback');type(row.type);flags(row,'fallback');
  if(!p.available.includes(row.type)||!p.tested.includes(row.type))r.blockers.push('Confirm availability and sign-in tests for '+row.type+'.');
  if(row.type!=='local'&&!p.mapped.includes(row.type))r.blockers.push('Resolve remote role mappings for '+row.type+'.');
  if(row.type!=='local'&&!row.fallback)r.warnings.push('Local fallback is disabled for '+row.type+'. Rehearse provider loss with console access.');
 }
 if(p.before.fallback||p.after.fallback){
  if(!p.available.includes('local'))r.blockers.push('The requested local fallback is absent from the inventory.');
  else if(!p.tested.includes('local'))r.blockers.push('Confirm a local fallback sign-in before changing or restoring the provider.');
 }
 compare(p,r,{type:'Authentication source',fallback:'Fallback'});
 r.warnings.push('Only source choice and fallback are compared. No authentication request was made.');
 r.restore.push('Retain the original provider and role mappings. Test a fresh local session and a mapped account after restoration.');
});

function ilx(p,r){
 flags(p,'provisioned archiveAvailable dependenciesSaved');
 if(!p.provisioned)r.blockers.push('Confirm iRules LX provisioning and workspace visibility.');
 if(!p.archiveAvailable||!p.dependenciesSaved)r.blockers.push('Preserve the original archive and all consumer references.');
 // Mirrors ILX_VALIDATION_UNSAFE in offline/src/appliance.rs.
 r.blockers.push('Keep iRules LX replay disabled. A workspace persisted after validation and discard on this build.');
 r.restore.push('Recover from a separate, tested archive. Compare workspace files, plugins and consumers before allowing traffic.');
}
function workspaceRevision(w){
 fields(w,'revision extensions');label(w.revision);list(w.extensions,label);
}
const workspace=reviewTask('ilx','Workspace',{
 name:'/Common/events',provisioned:true,archiveAvailable:true,dependenciesSaved:true,
 consumers:[{plugin:'/Common/processor',extension:'events'}],
 before:{revision:'v1',extensions:['events']},after:{revision:'v2',extensions:['events','metrics']}
},(p,r)=>{
 fields(p,'name provisioned archiveAvailable dependenciesSaved consumers before after');
 path(p.name);workspaceRevision(p.before);workspaceRevision(p.after);
 list(p.consumers,item=>{
  fields(item,'plugin extension');path(item.plugin);label(item.extension);
  if(!p.before.extensions.includes(item.extension)||!p.after.extensions.includes(item.extension))
   r.blockers.push('Resolve the extension used by '+item.plugin+' in both revisions.');
 },item=>item.plugin);
 compare(p,r,{revision:'Workspace revision',extensions:'Extensions'});
 ilx(p,r);
});
const plugin=reviewTask('ilx','Plugin',{
 name:'/Common/processor',provisioned:true,archiveAvailable:true,dependenciesSaved:true,
 workspaces:[{name:'/Common/events',extensions:['events','metrics']}],consumers:['/Common/event_rule'],
 before:{workspace:'/Common/events',extension:'events'},after:{workspace:'/Common/events',extension:'metrics'}
},(p,r)=>{
 fields(p,'name provisioned archiveAvailable dependenciesSaved workspaces consumers before after');
 path(p.name);list(p.consumers,path);
 list(p.workspaces,item=>{
  fields(item,'name extensions');path(item.name);list(item.extensions,label);
 },item=>item.name);
 for(const row of [p.before,p.after]){
  fields(row,'workspace extension');path(row.workspace);label(row.extension);
  if(!p.workspaces.find(w=>w.name===row.workspace)?.extensions.includes(row.extension))
   r.blockers.push('Resolve '+row.extension+' in '+row.workspace+' before reviewing the plugin binding.');
 }
 if(p.consumers.length)r.warnings.push('Review '+p.consumers.length+' dependent iRule bindings without loading plugin code.');
 compare(p,r,{workspace:'Workspace',extension:'Plugin extension'});
 ilx(p,r);
});

// Fixed file preview only. Never interpolate metadata or send it to a tool.
export function renderTemplateExample(content,el){
 const example=el('details');
 example.className='planVerify';
 example.append(el('summary','View the detached template file checked on both VEs'),
  el('p','Both VEs accepted this exact bigip.conf file for merge validation on TMOS 17.5.1.6 build 0.0.25. One ran ASM and LTM. The other ran APM and LTM. Neither installed the template during those checks.'),
  el('pre','sys application template /Common/qa_template { description qa actions { definition { implementation { return } } } }\n'),
  el('h4','Before testing'),
  el('p','The definition returns immediately. Check that /Common/qa_template is absent and no service references it. Save the original inventory.'),
  el('h4','Recovery to verify'),
  el('p','Remove only the newly created template if its definition and description still match and no service uses it. Stop on drift. Compare the full inventory with the original after removal. Check the application template list separately. The recursive root listing can omit templates.'),
  el('p','On your target, installation and rollback remain unverified. This read-only example stays outside the change plan and the settings comparison.'));
 content.append(example);
}

const definition={revision:'v1',minimum:'17.5.0.0',maximum:'17.5.1.6',modules:['ltm'],variables:['pool'],objects:['/Common/app_pool']};
const template=reviewTask('app','Template',{
 name:'/Common/application',tmos:'17.5.1.6',availableModules:['ltm'],variableNames:['pool','listener'],
 originalTemplateSaved:true,objectsSaved:true,before:definition,after:{...definition,revision:'v2',
  variables:['pool','listener'],objects:['/Common/app_pool','/Common/app_vip']}
},(p,r)=>{
 fields(p,'name tmos availableModules variableNames originalTemplateSaved objectsSaved before after');
 path(p.name);flags(p,'originalTemplateSaved objectsSaved');
 list(p.availableModules,label);list(p.variableNames,label);
 const target=version(p.tmos);
 for(const row of [p.before,p.after]){
  fields(row,'revision minimum maximum modules variables objects');
  label(row.revision);list(row.modules,label);list(row.variables,label);list(row.objects,path);
  const min=version(row.minimum),max=version(row.maximum);
  if(min>max||target<min||target>max)r.blockers.push('Review the TMOS version range of '+row.revision+'.');
  for(const m of row.modules)if(!p.availableModules.includes(m))r.blockers.push('Resolve module '+m+' required by '+row.revision+'.');
  for(const v of row.variables)if(!p.variableNames.includes(v))r.blockers.push('Resolve the required variable name '+v+'.');
 }
 if(!p.originalTemplateSaved||!p.objectsSaved)r.blockers.push('Preserve both the previous template and its generated objects.');
 if(p.before.objects.some(o=>!p.after.objects.includes(o)))r.warnings.push('Review consumers of generated objects removed by this revision.');
 compare(p,r,{revision:'Template revision',minimum:'Minimum TMOS',maximum:'Maximum TMOS',modules:'Required modules',
  variables:'Variable names',objects:'Managed objects'});
 r.warnings.push('Studio compared metadata only. On both TMOS 17.5.1.6 VEs, the description-only template command failed without a confirmed MCPD code. File validation rejected the same description-only template with 01070734:3.',
  'Include a definition action with an implementation. Both VEs accepted the sample file with and without a presentation section. File validation did not install the template, check generated objects or verify rollback.');
 r.restore.push('Recover the previous template, service variables and all owned objects. Compare the entire generated configuration.');
});

function router(value){
 check(typeof value==='string'&&value.length<=15,'Use a unicast IPv4 router address.');
 const parts=value.split('.');
 check(parts.length===4&&parts.every(v=>/^(0|[1-9]\d{0,2})$/.test(v)&&+v<=255)&&
  +parts[0]>0&&+parts[0]!==127&&+parts[0]<224&&!(+parts[0]===169&&+parts[1]===254),'Use a unicast IPv4 router address.');
}
const inbound=reviewTask('lc','Inbound load balancing',{
 provisioned:true,linkStateSaved:true,sites:['/Common/east','/Common/west'],
 links:[{name:'/Common/primary',site:'/Common/east',router:'192.0.2.36',healthy:true},
  {name:'/Common/alternate',site:'/Common/west',router:'192.0.2.37',healthy:true}],
 before:{preferred:'/Common/primary',fallback:'/Common/alternate'},
 after:{preferred:'/Common/alternate',fallback:'/Common/primary'}
},(p,r)=>{
 fields(p,'provisioned linkStateSaved sites links before after');
 flags(p,'provisioned linkStateSaved');list(p.sites,path);
 if(!p.provisioned||!p.linkStateSaved)r.blockers.push('Confirm Link Controller provisioning and preserve the original link inventory.');
 const routers=new Set();
 list(p.links,item=>{
  fields(item,'name site router healthy');path(item.name);path(item.site);router(item.router);flags(item,'healthy');
  if(!p.sites.includes(item.site))r.blockers.push('Resolve the data center for '+item.name+'.');
  if(routers.has(item.router))r.blockers.push('Each link in this review needs a distinct router.');
  routers.add(item.router);
 },item=>item.name);
 for(const row of [p.before,p.after]){
  fields(row,'preferred fallback');path(row.preferred);path(row.fallback);
  const [primary,secondary]=[row.preferred,row.fallback].map(id=>p.links.find(link=>link.name===id));
  if(!primary?.healthy||!secondary?.healthy||primary===secondary)
   r.blockers.push('Select two distinct healthy links for normal selection and withdrawal.');
  else if(primary.site===secondary.site)r.warnings.push('Both links share a data center. Site failure can affect both choices.');
 }
 compare(p,r,{preferred:'Preferred link',fallback:'Fallback link'});
 if(!r.blockers.length)r.warnings.push('With the preferred link withdrawn, the supplied health flags leave '+p.after.fallback+' as the fallback. Test actual inbound answers and failback separately.');
 r.restore.push('Preserve shared data centers and router assignments. Restore the original selection and verify answers during withdrawal and recovery.');
});

export const reviews=Object.freeze([user,provider,workspace,plugin,template,inbound]);
