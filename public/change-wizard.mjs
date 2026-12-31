import {renderExercise,previewDeclaration,usesDeclaration} from './operation-exercise.mjs';
import {comparisonFor,taskComparison} from './task-comparison.mjs';
import {planActions} from './plan-actions.mjs';
import {listener107Panel} from './listener-scope107.mjs';
import {surveyReview,moduleRequirement,moduleGuidance} from './survey-review106.mjs';
import {extendedOperation,extendedQualified,moduleScoped,moduleProfile} from './extended-operations.mjs';
import {ve107Form,ve107Proposal,ve107Profile,ve107Requirement,ve107Levels,file107Profile} from './ve-scope107.mjs';
import {declarationReview} from './declaration-review.mjs';
import {recordedBatch,editorRows,profileRows,routeRows} from './recorded-batches.mjs';
import {generatedRecovery,boundRecovery,combinedConstraint} from './rollback-evidence.mjs';
// Only registered, bounded operations can generate executable text.
// All other modules produce a planning document with an explicit hold.
export const catalog=[
 ['ltm','Local Traffic','Virtual server pool','Pool monitor','Node connection limit','TLS profile','iRule','Create virtual server','Create node','Create pool'],
 ['asm','Advanced WAF / ASM','WAF policy','Policy attachment','Signature settings'],
 ['apm','Access Policy Manager','Access profile','Access policy','AAA server','Per-request policy'],
 ['gtm','BIG-IP DNS / GTM','Wide IP','DNS pool','Data center','DNS listener'],
 ['afm','Advanced Firewall','Firewall policy','Rule list','Address list','DoS profile'],
 ['net','Network','VLAN','Create tagged VLAN','Self IP','Route domain','Static route','Interface'],
 ['sys','System & platform','DNS resolvers','NTP','Logging','Provisioning','Management settings'],
 ['cm','High availability & sync','Device group','Traffic group','Config sync','Failover'],
 ['auth','Identity & administration','User role','Authentication provider','Partition'],
 ['sslo','SSL Orchestrator','Topology','Service chain','Security policy'],
 ['pem','Policy Enforcement Manager','Enforcement policy','Subscriber profile'],
 ['cgnat','Carrier-grade NAT','LSN pool','Translation settings'],
 ['avr','Application Visibility & Reporting','Analytics profile','Reporting settings'],
 ['ssl','SSL profiles','Client SSL profile','Server SSL profile','Create TLS virtual server'],
 ['irules','iRules','Rule reference','Rule attachment'],
 ['ilx','iRules LX','Workspace','Plugin'],
 ['lc','Link Controller','Link','Inbound load balancing'],
 ['swg','Secure Web Gateway','Access profile','URL filter'],
 ['urldb','URL database','Category','Database settings'],
 ['fps','Fraud Protection Service','Protection profile','Alert settings'],
 ['vcmp','Virtual Clustered Multiprocessing','Guest','Resource allocation'],
 ['security','Shared security','Logging profile','Bot defense','DoS protection'],
 ['analytics','Analytics & telemetry','Statistics','Telemetry export'],
 ['ltm-dns','DNS services','DNS profile','Cache','Resolver'],
 ['sys-file','Certificates & keys','Certificate reference','Chain reference'],
 ['app','Application services','Application service','Template']
];
export function provision(text){
 const found=new Map();
 for(const m of text.matchAll(/(?:^|\n)\s*(?:sys\s+)?provision\s+(?:\/Common\/)?([\w.-]+)\s*\{([^{}]*)\}/gi)){
   const key=m[1].toLowerCase();
   if(key.length>40||found.size>=100)continue;
   found.set(key,found.has(key)?'ambiguous':m[2].match(/\blevel\s+(\w+)/)?.[1]||'unspecified');
 }
 return found;
}
const schema={
 'TLS profile':['Virtual server','Client SSL profile','virtual','attach-tls'],
 'Certificate reference':['New client SSL profile','Certificate reference','client-ssl','certificate'],
 'VLAN':['New VLAN','MTU in bytes','vlan','mtu'],
 'Route domain':['New route domain','Route domain ID','route-domain','domain-id'],
 'Static route':['New route','Destination network / prefix','route','gateway'],
 'Client SSL profile':['New client SSL profile','Parent profile','client-ssl','client-ssl'],
 'Server SSL profile':['New server SSL profile','Parent profile','server-ssl','server-ssl'],
 'Interface':['New VLAN','Untagged data interface','vlan','interface'],
 'Self IP':['New self IP','VLAN path','self','self-ip'],
 'Create tagged VLAN':['VLAN','802.1Q tag','vlan','tag'],
 'Create virtual server':['Virtual server','Pool','virtual','destination'],
 'Create TLS virtual server':['Virtual server','Pool','virtual','destination'],
 'Create node':['Node','IPv4 address','node','address'],
 'Create pool':['Pool','First node (/Partition/name)','pool','members'],
 'Virtual server pool':['Virtual server','New default pool','virtual','pool'],
 'Pool monitor':['Pool','New monitor','pool','monitor'],
 'Node connection limit':['Node','Connection limit','node','connection-limit']
};
const path=/^\/[A-Za-z0-9_-][A-Za-z0-9_.-]*(?:\/[A-Za-z0-9_-][A-Za-z0-9_.-]*)+$/;
const assert=(v,message)=>{if(!v)throw Error(message)};
function specFor(module,task){
 if(!Object.hasOwn(schema,task)||!catalog.some(([id,,...tasks])=>id===module&&tasks.includes(task)))return null;
 return schema[task];
}
function extensionFor(module,task){
 if(!catalog.some(([id,,...tasks])=>id===module&&tasks.includes(task))||specFor(module,task))return;
 return extendedOperation(module,task);
}
function extensionHold(op){
 const review=surveyReview(op.module,op.task);
 if(review)return review.outcome+' '+review.remedy;
 if(op.hold)return op.hold;
 if(op.task==='Application service')return 'MCPD rejected the combined inverse with 01020036. Keep the service out of a deployment plan.';
 if(op.kind==='ltm rule')return 'TMSH refused inline iRule creation before MCPD validation. Review the rule as a declaration instead.';
 return 'Verification and rollback are unavailable for this task. Remove it to verify the other changes separately.';
}
function ipv4(value){
 return typeof value==='string'&&value.split('.').length===4&&value.split('.').every(n=>/^(0|[1-9]\d{0,2})$/.test(n)&&+n<256);
}
function servicePort(port){
 assert(typeof port==='string'&&/^[1-9]\d{0,4}$/.test(port)&&+port<=65535,'Use a service port from 1 to 65535.');
}
export function compileStep(x){
 const spec=specFor(x.module,x.task);
 if(!spec){
   const op=extensionFor(x.module,x.task);
   if(!op?.compile||(x.object===undefined&&x.value===undefined))return null;
   const command=op.compile(x);
   assert(typeof command==='string'&&command.length<=1024&&/^(create|modify) [A-Za-z0-9_./:{} -]+$/.test(command),
    'This task cannot produce a single bounded command.');
   return command;
 }
 assert(typeof x.object==='string'&&typeof x.value==='string','Expected text fields.');
 assert(x.object.length<=180&&path.test(x.object),'Use a full object path such as /Common/shop.');
 if((['tag','interface','mtu'].includes(spec[3])&&x.object==='/Common/vlan')||(spec[3]==='self-ip'&&x.value==='/Common/vlan'))
   throw new Error('MCPD 01070088 rejected /Common/vlan. Choose another VLAN name such as /Common/qa_client and update its references.');
 if(spec[3]==='attach-tls'){
   assert(x.value==='/Common/clientssl','Only the built-in /Common/clientssl profile is supported for this attachment.');
   return 'modify ltm virtual '+x.object+' profiles add { /Common/clientssl { context clientside } }';
 }
 if(spec[3]==='certificate'){
   assert(x.value==='/Common/default.crt'&&x.object!=='/Common/clientssl'&&x.object!=='/Common/clientssl-insecure-compatible','Use a new profile name and the built-in lab certificate.');
   return 'create ltm profile client-ssl '+x.object+' defaults-from /Common/clientssl cert /Common/default.crt key /Common/default.key';
 }
 if(spec[3]==='mtu'){
   assert(/^[1-9]\d{2,3}$/.test(x.value)&&+x.value>=1280&&+x.value<=9000,'Choose an MTU from 1280 to 9000 for this editor.');
   return 'create net vlan '+x.object+' mtu '+x.value;
 }
 if(spec[3]==='domain-id'){
   assert(/^\/Common\/[^/]+$/.test(x.object)&&x.object!=='/Common/0'&&/^[1-9]\d{0,4}$/.test(x.value)&&+x.value<=65535,'Enter a new /Common domain and an ID from 1 to 65535.');
   return 'create net route-domain '+x.object+' id '+x.value;
 }
 if(spec[3]==='gateway'){
   const [network,prefix,...extra]=x.value.split('/');
   const unicast=ip=>ipv4(ip)&&![0,127].includes(+ip.split('.')[0])&&+ip.split('.')[0]<224;
   assert(/^\/Common\/[^/]+$/.test(x.object)&&!extra.length&&unicast(network)&&/^(?:[1-9]|[12]\d|30)$/.test(prefix)&&unicast(x.address),'Enter a /Common route, an IPv4 network with prefix /1 to /30, and a unicast gateway.');
   const n=ip=>ip.split('.').reduce((sum,b)=>sum*256+Number(b),0);
   const span=2**(32-Number(prefix));
   assert(n(network)%span===0&&Math.floor(n(network)/span)!==Math.floor(n(x.address)/span),'Use a network address and a gateway outside the destination subnet.');
   return 'create net route '+x.object+' network '+x.value+' gw '+x.address;
 }
 if(spec[3]==='interface'){
   assert(/^[1-9][0-9]?\.[1-9][0-9]?$/.test(x.value),'Enter a numbered data interface such as 1.1. Confirm it is free on the target.');
   return 'create net vlan '+x.object+' interfaces add { '+x.value+' { untagged } }';
 }
 if(['client-ssl','server-ssl'].includes(spec[3])){
   const parent='/Common/'+spec[3].replace('-','');
   assert(x.value===parent,'Only inheritance from '+parent+' is modeled.');
   assert(!['/Common/clientssl','/Common/serverssl'].includes(x.object),'Choose a new profile name instead of a built-in profile.');
   return 'create ltm profile '+spec[3]+' '+x.object+' defaults-from '+parent;
 }
 if(spec[3]==='tag'){
   if(x.value==='auto')return 'create net vlan '+x.object;
   assert(/^[1-9]\d{0,3}$/.test(x.value)&&+x.value<=4094,'Use a VLAN tag from 1 to 4094 or choose automatic allocation.');
   return 'create net vlan '+x.object+' tag '+x.value;
 }
 if(spec[3]==='address'){
   assert(ipv4(x.value),'Use a valid IPv4 address.');
   return 'create ltm node '+x.object+' address '+x.value;
 }
 assert(spec[3]==='connection-limit'?/^(0|[1-9]\d{0,9})$/.test(x.value)&&Number(x.value)<=4294967295:
   x.value.length<=180&&path.test(x.value),'Use a valid full path or an unsigned connection limit.');
 if(spec[3]==='self-ip'){
   const [ip,prefix,extra]=typeof x.address==='string'?x.address.split('/'):[];
   assert(extra===undefined&&ipv4(ip)&&/^(?:[1-9]|[12][0-9]|30)$/.test(prefix),
     'Enter a self IPv4 address and prefix from /1 to /30.');
   const octets=ip.split('.').map(Number);
   const span=2**(32-Number(prefix)),host=octets.reduce((a,v)=>a*256+v,0)%span;
   assert(octets[0]>0&&octets[0]!==127&&octets[0]<224&&host>0&&host<span-1,
     'Use a unicast host address within the subnet.');
   return 'create net self '+x.object+' address '+x.address+' vlan '+x.value+' allow-service none';
 }
 if(spec[3]==='destination'){
   assert(ipv4(x.address),'Use a valid destination IPv4 address.');
   servicePort(x.port);
   let tls='';
   if(x.module==='ssl'){
     assert(typeof x.profile==='string'&&path.test(x.profile)&&x.profile.length<=180,'Choose an existing client SSL profile by full path.');
     tls=' '+x.profile+' { context clientside }';
   }
   const partition=x.object.slice(0,x.object.indexOf('/',1));
   return 'create ltm virtual '+x.object+' destination '+partition+'/'+x.address+':'+x.port+' ip-protocol tcp pool '+x.value+' profiles add { /Common/tcp { }'+tls+' }';
 }
 if(spec[3]==='members'){
   servicePort(x.port);
   return 'create ltm pool '+x.object+' members add { '+x.value+':'+x.port+' { } }';
 }
 return ['modify','ltm',spec[2],x.object,spec[3],x.value].join(' ');
}
// Guided forms produce the same typed edits as the module editor. A draft
// remains local until its owner explicitly hands it to the advanced plan.
const guides={
 service:['Publish an application','Create a node, pool and virtual server, with optional client TLS.'],
 network:['Set up a network','Create a tagged VLAN and a self IP with port lockdown.'],
 route:['Switch a virtual server pool','Point an existing virtual server at an existing pool.'],
 monitor:['Change a health monitor','Choose a monitor for an existing pool.'],
 limit:['Limit node connections','Set the maximum connections for a backend node.']
};
function guidedPath(value){
 assert(typeof value==='string'&&value.trim(),'Enter an object name.');
 const name=value.trim();
 return name.startsWith('/')?name:'/Common/'+name;
}
export function guidedEdits(kind,data){
 const rows=[];
 const add=(module,task,object,value,extra={})=>{
  const [,label,...tasks]=catalog.find(r=>r[0]===module);
  const entry={module,label,tasks,task,object,value,...extra};
  const parent=rows.at(-1);
  if(parent)entry.requires=parent.module+' / '+parent.task+' / '+parent.object;
  assert(compileStep(entry),'Unsupported task.');
  rows.push(entry);
 };
 const name=guidedPath(data.name);
 if(kind==='service'){
  assert(data.front!==data.backend,'Use different addresses for the virtual server and backend.');
  assert(['TCP','Client TLS'].includes(data.protocol),'Choose TCP or client TLS.');
  const secure=data.protocol==='Client TLS';
  add('ltm','Create node',name+'-node',data.backend);
  add('ltm','Create pool',name+'-pool',name+'-node',{port:data.backendPort});
  add(secure?'ssl':'ltm',secure?'Create TLS virtual server':'Create virtual server',
   name+'-vs',name+'-pool',{address:data.front,port:data.port,...(secure?{profile:guidedPath(data.profile)}:{})});
 }else if(kind==='network'){
  add('net','Create tagged VLAN',name,data.tag);
  add('net','Self IP',name+'-self',name,{address:data.address});
 }else if(kind==='route')add('ltm','Virtual server pool',name,guidedPath(data.pool));
 else if(kind==='monitor')add('ltm','Pool monitor',name,guidedPath(data.monitor));
 else if(kind==='limit')add('ltm','Node connection limit',name,data.limit);
 else throw Error('Choose a supported task.');
 return rows;
}

// A disposable model for checking the user's exact batch. Never use its
// fictional starting values as evidence of a device's recovery state.
export function ruleModel(changes){
 const made=new Set(),objects=new Map(),names=new Set(),addresses=new Set();
 for(const x of changes){
  const command=compileStep(x);
  assert(specFor(x.module,x.task)&&command&&command===x.command,'This change has no offline rule model.');
  const kind=specFor(x.module,x.task)[2];
  if(command.startsWith('create '))made.add(kind+' '+x.object);
  for(const text of [x.object,x.value,x.address])if(text){
   names.add(text);addresses.add(text.split('/')[0]);
  }
 }
 let slot=0;
 function ip(){
  while(++slot<255){
   const address='192.0.2.'+slot;
   if(!addresses.has(address))return address;
  }
  throw Error('Split this plan into smaller batches to check offline.');
 }
 function add(kind,name,definition){
  const key=kind+' '+name;
  if(!made.has(key)&&!objects.has(key))objects.set(key,definition());
 }
 const pool=name=>add('pool',name,()=> 'ltm pool '+name+' { monitor /Common/tcp }');
 for(const x of changes){
  const field=specFor(x.module,x.task)[3];
  if(field==='pool'||field==='destination')pool(x.value);
  if(field==='pool'||field==='attach-tls')add('virtual',x.object,()=>{
   const partition=x.object.split('/')[1];
   let old='/'+partition+'/studio-original';
   while(names.has(old))old+='x';
   if(changes.some(c=>c.object===x.object&&c.task==='TLS profile')){
     const node=old+'-node',address=ip();
     add('node',node,()=> 'ltm node '+node+' { address '+address+' }');
     add('pool',old,()=> 'ltm pool '+old+' { members { '+node+':8080 { address '+address+' } } monitor /Common/tcp }');
   }else pool(old);
   return 'ltm virtual '+x.object+' { destination /'+partition+'/'+ip()+':443 ip-protocol tcp pool '+old+' profiles { /Common/tcp { } } }';
  });
  if(field==='monitor'){
   add('pool',x.object,()=> 'ltm pool '+x.object+' { monitor '+(x.value==='/Common/tcp'?'/Common/http':'/Common/tcp')+' }');
  }
  if(field==='members'||field==='connection-limit'){
   const name=field==='members'?x.value:x.object;
   add('node',name,()=> 'ltm node '+name+' { address '+ip()+' connection-limit '+(changes.some(y=>y.object===name&&y.value==='0')?'10':'0')+' }');
  }
  if(field==='self-ip')add('vlan',x.value,()=> 'net vlan '+x.value+' { }');
  if(field==='destination'&&x.module==='ssl'&&x.profile!=='/Common/clientssl')add('client-ssl',x.profile,()=> 'ltm profile client-ssl '+x.profile+' { defaults-from /Common/clientssl }');
 }
 return ['#TMSH-VERSION: 17.5.1.6','sys global-settings { hostname offline.example.invalid }',...objects.values(),''].join('\n');
}

// Accept only exact round-trips of supported editor operations. Never infer
// dependencies by dropping arguments from arbitrary TMSH.
export function ruleBatch(text){
 const lines=text.trim().split(/\r?\n/).map(s=>s.trim()).filter(Boolean);
 if(lines[0]==='create /cli transaction'){
  assert(lines.at(-1)==='submit /cli transaction validate-only','End the transaction with submit /cli transaction validate-only.');
  lines.shift();lines.pop();
 }
 const edits=lines.map(command=>{
  if(command.startsWith('create ltm profile ')){
   const [,,,type,object,,value]=command.split(' ');
   if(command.includes(' cert ')){
     const cert={module:'sys-file',task:'Certificate reference',object,value:command.split(' ')[8]};
     assert(compileStep(cert)===command,'Use the verified parent and built-in certificate and key references.');
     return cert;
   }
   const task=type==='client-ssl'?'Client SSL profile':'Server SSL profile';
   const x={module:'ssl',task,object,value};
   assert(compileStep(x)===command,'Use only a supported SSL profile with its built-in parent.');
   return x;
  }
  const [action,module,kind,object,field,value,...tail]=command.split(' ');
  const automatic=action==='create'&&module==='net'&&kind==='vlan'&&field===undefined;
  const key=[action,module,kind,automatic?'tag':field].join(' ');
  const task={
   'modify ltm virtual pool':'Virtual server pool',
   'modify ltm pool monitor':'Pool monitor',
   'modify ltm node connection-limit':'Node connection limit',
   'create ltm node address':'Create node',
   'create ltm pool members':'Create pool',
   'create net vlan interfaces':'Interface',
   'modify ltm virtual profiles':'TLS profile',
   'create net vlan mtu':'VLAN',
   'create net route-domain id':'Route domain',
   'create net route network':'Static route',
   'create net vlan tag':'Create tagged VLAN',
   'create net self address':'Self IP',
   'create ltm virtual destination':tail.length===11?'Create virtual server':'Create TLS virtual server'
  }[key];
  const x={module,task,object,value:automatic?'auto':value};
  if(task==='TLS profile')x.value=tail[1];
  if(task==='Static route')x.address=tail[1];
  if(task==='Interface')x.value=tail[1];
  if(task==='Create pool')[x.value,x.port]=(tail[1]||'').split(':');
  if(task==='Self IP'){x.address=value;x.value=tail[1]}
  if(field==='destination'){
   [x.address,x.port]=value.split('/').pop().split(':');
   x.value=tail[3];
   if(tail.length!==11){x.module='ssl';x.profile=tail[10]}
  }
  assert(task&&compileStep(x)===command,'This command is outside the file-free rule set. Use a supported wizard task or add a configuration to check the full batch.');
  return x;
 });
 const {changes,holds}=prepare(edits);
 assert(!holds.length&&changes.length>0&&changes.every((x,i)=>x.command===compileStep(edits[i])),
  'Check the order and dependencies of the commands.');
 return changes;
}

export function ruleResult(t,count){
 const constraint=combinedConstraint(t);
 const guidance=new Map([
  ['NO_BACKEND','The model has no backend members for this pool. Check the actual pool members before deployment.'],
  ['POOL_SWITCH','A pool switch redirects traffic. Confirm the destination pool is healthy.'],
  ['UNTESTED','Traffic has not been tested.'],
  ['SINGLE_BACKEND','Only one backend is modeled. Check redundancy on the target.']
 ]);
 const risk=t.change_report?.decision;
 return {passed:generatedRecovery(t)&&t.staged_count===count,blocked:risk==='BLOCK',review:risk==='REVIEW',
   findings:[...(constraint?[constraint.message]:[]),...(t.findings||[]).map(f=>[f.code,f.message,f.remediation].filter(Boolean).join(' ')),
    ...(t.change_report?.factors||[]).map(f=>guidance.get(f.code||f)||'Review the modeled risk of '+String(f.code||f).toLowerCase().replaceAll('_',' '))]};
}

// Only the file-free check uses placeholder objects. Never infer target state
// from an empty pool or missing network in that temporary model.
export function modelHelp(t,changes){
 const route=changes.find(x=>x.adapter.validation==='gateway'&&t.findings?.some(f=>
   f.code==='TRANSACTION'&&f.object==='net route '+x.object&&f.message?.startsWith('Load or create one directly connected self IP')));
 if(route)return 'For gateway '+route.address+', add a VLAN and one Self IP on its subnet under Network. Use a different host address for the Self IP. If these objects already exist, load the configuration containing both and verify again.';
 if(!t.change_report?.factors?.some(f=>f.code==='NO_BACKEND'))return '';
 const created=new Set(changes.filter(x=>x.adapter.validation==='members').map(x=>x.object));
 const pools=new Set();
 for(const x of changes){
   const field=x.adapter.validation;
   const pool=field==='monitor'?x.object:['destination','pool'].includes(field)?x.value:null;
   if(pool&&!created.has(pool))pools.add(pool);
 }
 if(!pools.size)return '';
 return 'Studio assumed no members for '+[...pools].join(', ')+'. Load the current configuration with the pool and its enabled members, then verify again.'+
   (changes.some(x=>x.adapter.validation==='destination'&&pools.has(x.value))?' For a new pool, add Create node and Create pool under Local Traffic before the virtual server.':'');
}

export function repository(raw){
 if(!raw)return null;
 const fail='Use a credential-free HTTPS repository URL without a query or fragment.';
 assert(/^https:\/\/[a-z0-9.-]+(:\d+)?\/[a-z0-9_.\/-]+$/i.test(raw),fail);
 const u=new URL(raw);
 assert(!u.username&&!u.password&&u.pathname.split('/').filter(Boolean).length>=2,fail);
 return u.href;
}
const prerequisites=new Map([
 ['ssl',['sys-file']],['sslo',['ssl','net']],['ltm',['net']],['cm',['sys']],
 ['asm',['ltm']],['apm',['ltm']],['afm',['net']],['gtm',['net']],['cgnat',['net']],
 ['pem',['ltm']],['avr',['ltm']],['ilx',['ltm']],['irules',['ltm']],['swg',['apm']]
]);
export function contract(module,task){
 const spec=specFor(module,task);
 const op=extensionFor(module,task);
 if(op){
  const qualified=extendedQualified(module,task);
  // Keep the original Rust/WASM model scope separate from typed previews.
  return {version:1,module,task,extension:true,mode:qualified?'qualified':'candidate',
   fields:[op.objectLabel,op.valueLabel,...(op.addressLabel?[op.addressLabel]:[])],
   reviewDependencies:[...new Set([...(prerequisites.get(module)||[]),...(moduleScoped(module,task)?moduleProfile:op.requires||[])])].filter(id=>id!==module),
   validation:'intent only',modelTargets:[],qualifiedVersions:[],apply:false,mcp:[],
   rollback:qualified?'Requires enrolled target review of the exact inverse':'Rollback unverified'};
 }
 const modeled=!!spec;
 return {version:1,module,task,fields:spec?spec.slice(0,2).concat(spec[3]==='gateway'?['IPv4 gateway']:spec[3]==='self-ip'?['Self IPv4 / prefix']:spec[3]==='members'?['Service port']:spec[3]==='destination'?['Destination IPv4','Service port',...(module==='ssl'?['Client SSL profile']:[])]:[]):['Object or service','Desired change'],
   reviewDependencies:prerequisites.get(module)||[],validation:spec?spec[3]:'intent only',
   modelTargets:modeled?['17.5.1.6']:[],qualifiedVersions:[],
   rollback:modeled?'Replay generated inverse against baseline':'No verified recovery adapter',
   mcp:modeled&&spec[3]!=='attach-tls'&&(module==='ltm'||(module==='ssl'&&spec[3]==='destination'))?['bigip_lab_inspect','bigip_lab_validate_transaction']:[],apply:false};
}
export function prepare(edits,levels=new Map()){
 if(edits.some(edit=>edit.ve107!==undefined||Object.hasOwn(edit,'file107'))){
  const form=ve107Proposal(edits);
  if(!form)return {changes:[],holds:['Choose one fixed configuration without edits or additional tasks. Keep the access policy and profile together, in that order.'],rollbackOrder:[]};
  const holds=ve107Levels(levels,form)?[]:['Check provisioning. '+(form.requirement??ve107Requirement)];
  const profile=file107Profile(form.family);
  const reviewDependencies=profile??(form.merge||form.family==='attach'?ve107Profile.filter(id=>id==='ltm'||levels.get(id)==='nominal'):ve107Profile);
  const changes=[];
  for(const [i,{module,task,object,value}] of form.rows.entries()){
   const adapter={...contract(module,task),extension:true,mode:'fixed',reviewDependencies,
    rollback:'The controller must check recovery for the enrolled target.'};
   changes.push({module,task,object,value,key:module+' / '+task+' / '+object,
    adapter,dependsOn:i?[changes[0].key]:[],...(form.family==='ldap'?
     {previewFormat:'Detached LDAP test',preview:form.preview,command:null,rollbackPreview:form.undo,requirement:form.requirement}:form.family==='wafsig'?
     {previewFormat:'Policy JSON',preview:form.preview,command:null,rollbackPreview:form.undo,requirement:form.requirement}:form.family==='wafgraph'?
     {previewFormat:'Two stages',preview:form.preview,command:null,rollbackPreview:form.undo,requirement:form.requirement}:form.merge?
     {previewFormat:'bigip.conf',preview:form.merge,command:null,rollbackPreview:form.undo,requirement:form.requirement}:
     {preview:form.commands[i],command:holds.length?null:form.commands[i],
      ...(['attach','udp','waft'].includes(form.family)?{rollbackPreview:form.undo,requirement:form.requirement}:{})})});
  }
  return {changes,holds,rollbackOrder:changes.map(r=>r.key).reverse()};
 }
 const rowsCreated=new Set(),holds=[],byKey=new Map(),ordered=[],seen=new Set();
 const extensionKeys=new Set();
 if(['swg','urldb'].every(id=>edits.some(e=>e.module===id))){
   holds.push('TMOS 17.5.1.6 rejected simultaneous SWG and URL database provisioning (01071ad3). Check which features are available under the current allocation. Verify available disk before changing levels.');
 }
 const rows=edits.map(({module,task,object,value,port,address,profile,requires})=>{
   const adapter=contract(module,task),op=extensionFor(module,task);
   const input={module,task,object,value,port,address,profile};
   const inventoryLevel=levels.get(['ssl','sys-file'].includes(module)?'ltm':module);
   const key=module+' / '+task+' / '+object;
   let command=null,preview=null;
   if(op){
     try{preview=previewDeclaration(input)??compileStep(input)}catch(e){holds.push(task+' · '+e.message)}
     if(adapter.mode==='candidate'||usesDeclaration(input))holds.push(task+' · Preview only. '+extensionHold(op));
     else if(module==='urldb'&&task==='Database settings'&&value==='true')
       holds.push('Automatic updates can only be re-enabled by restoring a previously enabled schedule. Choose false to review a new change.');
     else if(preview)command=preview;
     else holds.push('Complete the typed fields for '+task+'.');
     if(preview){
       const target=op.kind+' '+object.toLowerCase();
       if(extensionKeys.has(target))holds.push('Combine repeated edits to '+object+'.');
       extensionKeys.add(target);
     }
     for(const id of op.requires||[])if(levels.has(id)&&levels.get(id)!=='nominal')
       holds.push(task+' requires nominal '+id.toUpperCase()+' provisioning. Check the target inventory.');
   }else command=compileStep(input);
   if(adapter.validation==='destination'&&rowsCreated.has(object))holds.push('Only one virtual server creation is allowed per path.');
   if(adapter.validation==='destination')rowsCreated.add(object);
   if(byKey.has(key))holds.push('Consolidate duplicate edit '+key);
   if(module==='ilx')holds.push('iRules LX is offline only. A workspace persisted after validate-only and discard on TMOS 17.5.1.6. Check workspace archives separately after cleanup.');
   if(!op&&!command)holds.push(key+' needs a qualified adapter and recovery check.');
   // The paired VEs provide the URL category namespace through ASM or
   // APM even with the separate URLDB provisioning level set to none.
   const scopedDatabase=module==='urldb'&&['Category','Database settings'].includes(task)&&levels.get('ltm')==='nominal'&&
     ['asm','apm'].some(id=>levels.get(id)==='nominal');
   if(!scopedDatabase&&inventoryLevel&&!['nominal','minimum','dedicated'].includes(inventoryLevel))holds.push('Check provisioning for '+module);
   if(adapter.mode==='qualified'&&moduleScoped(module,task)){
    // A missing optional pasted inventory still permits a fresh controller
    // review. A supplied inventory must agree with every required level.
    if(levels.size&&(moduleProfile.some(id=>levels.get(id)!=='nominal')||
      [...levels].some(([id,level])=>!moduleProfile.includes(id)&&level!=='none')))
     holds.push('Check provisioning. '+moduleRequirement);
   }else if(adapter.mode==='qualified'){
    const other=[...levels].filter(([id,level])=>level!=='none'&&!['ltm','asm','apm'].includes(id));
    if(other.length||['ltm','asm','apm'].some(id=>levels.has(id)&&!['none','nominal'].includes(levels.get(id)))||
      (levels.has('ltm')&&levels.get('ltm')!=='nominal')||
      (levels.has('asm')&&levels.has('apm')&&levels.get('asm')===levels.get('apm')))
     holds.push('Check provisioning. This task requires nominal LTM plus either ASM or APM alone.');
   }
   const row={key,module,task,object,value,port,address,profile,inventoryLevel,command,...(op?{preview}:{}),...(preview&&usesDeclaration(input)?{previewFormat:'bigip.conf'}:{}),adapter,dependsOn:requires?[requires]:[]};
   byKey.set(key,row);return row;
 });
 const vlans=new Map(),ports=new Set(),profiles=new Map();
 for(const row of rows){
   const field=row.adapter.validation;
   if(['tag','interface','mtu'].includes(field)){
     if(vlans.has(row.object))holds.push('Create each VLAN only once. Choose either a tag or an untagged data interface.');
     vlans.set(row.object,row.key);
     if(field==='interface'){
       if(ports.has(row.value))holds.push('An interface can be untagged on only one VLAN.');
       ports.add(row.value);
     }
   }
   if(['client-ssl','server-ssl','certificate'].includes(field)){
     if(profiles.has(row.object))holds.push('Choose distinct names for the client and server SSL profiles.');
     profiles.set(row.object,row);
   }
 }
 for(const row of rows){
   if(row.adapter.extension){
     const parent={
      'gtm/Wide IP':'gtm / DNS pool','lc/Link':'gtm / Data center',
      'afm/Rule list':'afm / Address list','afm/Firewall policy':'afm / Rule list',
      'apm/Access profile':'apm / Access policy'
     }[row.module+'/'+row.task];
     const id=parent+' / '+row.value;
     if(parent&&byKey.has(id)&&!row.dependsOn.includes(id))row.dependsOn.push(id);
   }
   if(row.adapter.validation==='gateway'){
     for(const local of rows.filter(x=>x.adapter.validation==='self-ip')){
       const [ip,bits]=local.address.split('/');
       const subnet=v=>Math.floor(v.split('.').reduce((n,s)=>256*n+Number(s),0)/2**(32-Number(bits)));
       if(subnet(ip)===subnet(row.address)&&!row.dependsOn.includes(local.key))row.dependsOn.push(local.key);
     }
   }
   if(row.adapter.validation==='self-ip'&&vlans.has(row.value)&&!row.dependsOn.includes(vlans.get(row.value)))row.dependsOn.push(vlans.get(row.value));
   if(row.adapter.validation==='destination'&&row.module==='ssl'&&profiles.has(row.profile)){
     const parent=profiles.get(row.profile);
     if(!['client-ssl','certificate'].includes(parent.adapter.validation))holds.push('A client-side listener requires a client SSL profile.');
     else if(!row.dependsOn.includes(parent.key))row.dependsOn.push(parent.key);
   }
   const link=({destination:['Create pool',row.value],members:['Create node',row.value],pool:['Create pool',row.value],monitor:['Create pool',row.object],
     'connection-limit':['Create node',row.object]})[row.adapter.validation];
   if(['pool','attach-tls'].includes(row.adapter.validation)){
     for(const prefix of ['ltm / Create virtual server / ','ssl / Create TLS virtual server / ']){
       const key=prefix+row.object;
       if(row.adapter.validation==='attach-tls'&&byKey.get(key)?.module==='ssl')holds.push('The planned TLS listener already includes a client SSL profile.');
       if(byKey.has(key)&&!row.dependsOn.includes(key))row.dependsOn.push(key);
     }
   }
   if(link){
     const key=(row.adapter.validation==='self-ip'?'net / ':'ltm / ')+link.join(' / ');
     if(byKey.has(key)&&!row.dependsOn.includes(key))row.dependsOn.push(key);
   }
 }
 function visit(row,stack){
   if(seen.has(row))return;
   if(stack.has(row)){holds.push('Circular prerequisite at '+row.key);return}
   stack.add(row);
   for(const id of row.dependsOn){
     if(byKey.has(id))visit(byKey.get(id),stack);
     else holds.push('Replace missing prerequisite '+id);
   }
   stack.delete(row);seen.add(row);ordered.push(row);
 }
 for(const row of rows)visit(row,new Set());
 if(rows.length>1&&rows.some(row=>row.adapter.extension&&row.adapter.mode==='qualified'))
   holds.push('Review this qualified task in a single-change plan. Remove the other changes before live review.');
 if(rows.some(row=>row.adapter.extension)&&(rows.length>32||rows.map(r=>r.preview||r.command).join('\n').length>32000))
   holds.push('Split this plan into batches of at most 32 commands and 32,000 characters.');
 if(!rows.length)holds.push('Add a change first.');
 if(holds.length)for(const row of rows)if(row.adapter.extension)row.command=null;
 return {changes:ordered,holds,rollbackOrder:ordered.map(r=>r.key).reverse()};
}
export const strategies=['Offline simulation','Configuration dry run','Trusted sandbox VE','Single device','HA group','Canary','Rolling fleet'];
export function rollout(strategy,targets){
 const mode=strategies.indexOf(strategy);
 assert(mode>=0&&targets.every(t=>typeof t==='string'&&t===t.trim()&&/^[\w. /:-]+$/.test(t)),'Select a strategy and valid target labels.');
 assert(new Set(targets.map(t=>t.toLowerCase())).size===targets.length,'Remove duplicate target labels.');
 if(mode===3||mode===4)assert(targets.length===1,mode===3?'Select exactly one device.':'Enter one HA group label.');
 if(mode>=5)assert(targets.length>=2,'Enter at least two devices in rollout order.');
 const checks=['Recheck identity, provisioning, build and baseline','Verify signed approval and inverse','Compare readback and health before continuing'];
 if(mode===4)checks.push('Resolve peers, active role, sync state and failover readiness. Block on any unknown.');
 if(mode===5)checks.push('Stop after the first device for a separate health review.');
 return {waves:mode<3?[]:targets.map((target,i)=>({target,stage:mode===5&&!i?'Canary':strategy})),
   recovery:mode<3?[]:[...targets].reverse(),checks,execute:false};
}
export const providers=['GitHub','GitHub Enterprise','GitLab','Azure DevOps','Bitbucket','Other Git'];
export function gitSettings(provider,url,branch,directory,approval,authentication){
 if(!url)return null;
 const safe=s=>typeof s==='string'&&s.length<=160&&s.split('/').every(v=>/^[a-zA-Z0-9_][\w.-]*$/.test(v)&&!v.includes('..')&&!v.endsWith('.')&&!v.endsWith('.lock'));
 assert(providers.includes(provider)&&safe(branch)&&safe(directory)&&branch!=='HEAD','Check provider, branch and relative directory.');
 assert(['One reviewer','Two reviewers'].includes(approval)&&['Credential helper','CI identity'].includes(authentication),'Check review and authentication settings.');
 return {provider,url:repository(url),branch,directory,approval,authentication};
}


// Simulation sign-off never authorizes the separate live operator.
function simulationReview(evidence,model,count){
 const {tx,waf,recovery,device}=evidence||{};
 const block=message=>({ready:false,message:'Approval blocked. '+message});
 if(!tx)return block('Choose bigip.conf on the Verify step and run the current plan.');
 const failure=tx.findings?.find(f=>['FAIL','ERROR'].includes(f.level));
 if(['FAIL','ERROR'].includes(tx.forward_status??tx.status)){
   const detail=failure?' '+failure.code+(failure.line?' at line '+failure.line:'')+'. '+failure.message:'';
   return block('Offline validation failed.'+detail+' Correct the change and rerun the full batch.');
 }
 if(waf&&(waf.status!=='PASS'||recovery?.status!=='PASS'))
   return block('Resolve the WAF policy findings and verify that the original policy can be restored.');
 if(!generatedRecovery(tx))
   return block('Rollback is unverified. Load the original configuration with all dependencies. Revise the change until the inverse restores that baseline.');
 if(tx.status!=='PASS'||tx.staged_count!==count||tx.change_report?.decision!=='READY_FOR_REVIEW')
   return block('Rollback passed, but this plan needs review. Check the findings below, revise the affected objects and verify again.');
 if(!device&&model==='Offline only')
   return {ready:true,message:'Offline simulation only. The rollback restored the original objects in the model. No device was changed.'};
 if(device?.native==='NATIVE_NONZERO'&&/^[a-f0-9]{8}$/i.test(device.messageId))
   return block('The VE rejected this change (MCPD '+device.messageId+'). Review the affected objects and dependencies, correct the batch and inspect the VE again.');
 const hashes=tx.change_report.sha256;
 if(device?.state!=='verified'||device.native!=='NATIVE_PASS'||device.agreement!=='BOTH_PASS'||
    device.risk!=='READY_FOR_REVIEW'||device.reviewRequired!==false||device.validationOnly!==true||
    device.deploymentApproved!==false||!Number.isSafeInteger(device.expires)||device.expires<=Date.now()||
    ![device.profile,device.fullBaseline,device.baseline,device.proposal,device.inverse].every(h=>typeof h==='string'&&/^[a-f0-9]{64}$/.test(h))||
    device.rehearsed!==true||!device.inverse||device.inverse!==hashes?.rollback||device.build!=='0.0.25'||
    device.unchanged!==true||device.version!=='17.5.1.6'||!device.proposal||device.proposal!==hashes?.proposal||
    !device.baseline||device.baseline!==hashes?.baseline)
   return block('Matching MCPD evidence is missing. Inspect the trusted VE, rerun this batch against its current baseline and validate the same commands on that VE.');
 return {ready:true,message:'MCPD validated the forward batch and a combined rehearsal with the inverse. Live restoration remains unproven. Deployment is disabled.'};
}

export function changeWizard({$,el,work,verifier,download,api,livePlans}){
 const declarationDrafts=new Map();
 const dialog=$('changeFlow'),content=$('flowContent'),buttons=$('flowButtons');
 const stages=['Modules','Configure','Dry run','Targets','Repository','Verify','Rollback','Approval','Status'];
 let strategy=strategies[0],directory='plans',authentication='Credential helper',approval='One reviewer',approved=null;
 let step=0,edits=[],levels=new Map(),current=null,targets='',url='',provider='GitHub',branch='main',model='Offline only';
 let simple=true,goal='',quick=[],drafts={};
 let rules=null,baseline=null,checked=null,checking=false,practice=false;
 let view=0;
 const planFile=el('input');planFile.type='file';planFile.id='planFile';
 function discardCheck(){rules=null;checked=null;approved=null}
 function offlineEvidence(revision){
   return checked?.file===baseline&&checked?.revision===revision?checked.result:null;
 }
 function selectBaseline(file){
   practice=false;baseline=file;if(!file)planFile.value='';
   discardCheck();
 }

 function updateLauncher(){
   const label=$('setupLabel');
   if(!label)return;
   const pending=step>0||current||edits.length||Object.keys(drafts).length;
   label.textContent=pending?'Resume configuration':'Start guided setup';
 }
 const choose=kind=>{
   goal=kind;
   drafts[kind]??={protocol:'TCP',port:'80',backendPort:'80',profile:'',monitor:'http'};
   go(1);
 };
 const btn=(title,fn,primary=false)=>{
   const b=el('button',title);if(primary)b.className='primary';
   b.onclick=()=>{try{$('flowError').textContent='';fn()}catch(e){$('flowError').textContent=e.message}};return b;
 };
 function field(label,value,update,opts,placeholder=''){
   const l=el('label',label),input=el(opts?'select':'input');
   if(opts)for(const x of opts)input.append(new Option(x,x));
   input.autocomplete='off';input.maxLength=300;input.value=value;input.placeholder=placeholder;
   input.oninput=()=>update(input.value.trim());l.append(input);content.append(l);return input;
 }
 function go(n){
   if(n===0&&practice)selectBaseline(null);
   step=n;draw();
 }
 function next(label,act=()=>go(step+1)){buttons.append(btn(label,act,true))}
 function clear(){
   declarationDrafts.clear();
   verifier.detachPlan();selectBaseline(null);
   strategy=strategies[0];directory='plans';authentication='Credential helper';approval='One reviewer';approved=null;
   edits=[];current=null;levels=new Map();step=0;simple=true;goal='';quick=[];drafts={};targets=url='';branch='main';provider='GitHub';model='Offline only';
   dialog.close();content.replaceChildren();buttons.replaceChildren();updateLauncher();
 }
 function draw(){
   const revisionView=++view;
   content.replaceChildren();buttons.replaceChildren();$('flowError').textContent='';
   const visible=simple?[0,1,5,6,7,8]:stages.map((_,i)=>i);
   $('flowSteps').className=simple?'guidedSteps':'';
   $('flowSteps').replaceChildren(...visible.map((i,n)=>{
     const name=simple?({0:'Task',1:'Details',8:'Status'}[i]||stages[i]):stages[i];
     const s=el('span',(n+1)+' '+name);
     s.className=i===step?'here':i<step?'past':'';
     if(i===step)s.setAttribute('aria-current','step');
     return s;
   }));
   const heading=$('flowHeading');
   heading.textContent=['What are you configuring?',current?.label||'Configure','How should we test the change?','Which devices are in scope?','Where should the plan go?','Review your change plan','Check restoration and impact','Review simulation','Execution status'][step];
   const note=t=>content.append(el('p',t));
   function tagChoice(input){
     const auto=btn('Use automatic tag',()=>{
       input.value='auto';input.dispatchEvent(new Event('input'));input.focus();
     });
     content.append(auto);
     note('Enter a fixed tag from 1 to 4094 or let BIG-IP allocate one. A fixed tag requires separate setup and rollback transactions.');
   }
   if(practice){
     const notice=el('p','Practice only. This example uses a sample node with a current connection limit of 20. Your BIG-IP configuration is not involved.');
     notice.className='practiceNotice';content.append(notice);
   }
   if(step===0&&livePlans?.())planActions(content,api);
   const browse=()=>{simple=false;goal='';quick=[];go(0)};
   const advanced=()=>{
     edits=quick;quick=[];approved=null;delete drafts[goal];browse();
   };
   if(step>0)buttons.append(btn('Back',()=>go(simple&&step===5?1:step===2?0:step-1)));
   if(simple&&step===0){
     heading.textContent='What would you like to do?';
     note('Start with a task. Studio builds an offline plan and checks recovery before simulation sign-off.');
     const list=el('div');list.className='taskChoices';
     for(const [key,[name,description]] of Object.entries(guides)){
       const action=btn('',()=>choose(key));
       action.append(el('strong',name),el('span',description));list.append(action);
     }
     const more=btn('',browse);
     more.append(el('strong','Browse all modules'),el('span','Combine changes, plan DNS, firewall or access policies, and choose targets or Git.'));
     list.append(more);content.append(list);
     if(!Object.keys(drafts).length&&!baseline){
       const demo=el('div');demo.className='practiceChoice';
       demo.append(el('span','No configuration file handy? Walk through a sample node change.'),btn('Try a sample change',()=>{
         const file=new File(['#TMSH-VERSION: 17.5.1.6\nltm node /Common/example-node { address 192.0.2.20 connection-limit 20 }\n'],'sample-bigip.conf',{type:'text/plain'});
         const data=new DataTransfer();data.items.add(file);planFile.files=data.files;
         selectBaseline(file);practice=true;
         drafts.limit={name:'example-node',limit:'50'};choose('limit');
       }));
       content.append(demo);
     }

   }else if(simple&&step===1){
     const data=drafts[goal];
     heading.textContent=guides[goal][0];
     note('Short names use /Common. You can also enter a full partition path.');
     const form=el('div');form.className='simpleFields';
     content.append(form);
     const ask=(key,label,hint,options)=>{
       const l=el('label',label),input=el(options?'select':'input');
       if(options)for(const value of options)input.append(new Option(value,value));
       input.value=data[key]||'';input.placeholder=hint||'';input.autocomplete='off';input.maxLength=180;
       input.oninput=()=>{
         data[key]=input.value.trim();
         if(key==='protocol'){
           if(!data.portEdited)data.port=data.protocol==='TCP'?'80':'443';
           draw();content.querySelector('select').focus();
         }
         if(key==='port')data.portEdited=true;
       };
       l.append(input);form.append(l);return input;
     };
     if(goal==='service'){
       ask('name','Application name','shop');
       ask('protocol','Client connection','',['TCP','Client TLS']);
       ask('front','Virtual server IPv4','192.0.2.10');
       ask('port','Listening port','80');
       ask('backend','Backend IPv4','192.0.2.20');
       ask('backendPort','Backend port','80');
       if(data.protocol==='Client TLS'){
         ask('profile','Existing client SSL profile','/Common/clientssl');
         note('TLS ends at the virtual server. Backend traffic uses plain TCP.');
       }
       note('This creates one pool member. Confirm routing, monitoring and redundancy before use.');
     }else if(goal==='network'){
       ask('name','VLAN name','frontend');tagChoice(ask('tag','VLAN tag','100'));
       ask('address','Self IPv4 and prefix','192.0.2.1/24');
       note('No physical interface is assigned. The self IP allows no management services.');
     }else if(goal==='route'){
       ask('name','Existing virtual server','shop-vs');ask('pool','New default pool','green');
     }else if(goal==='monitor'){
       ask('name','Existing pool','shop-pool');ask('monitor','Monitor name','http');
       note('This replaces the current monitor selection. Check the original configuration first.');
     }else{
       ask('name','Existing node','shop-node');ask('limit','Connection limit','1000');
       note('A limit of 0 allows unlimited connections.');
     }
     next('Review change',()=>{quick=guidedEdits(goal,data);go(5)});
   }else if(step===0){
     const fixed=ve107Proposal(edits);
     if(!current&&!edits.length)content.append(btn('Guided tasks',()=>{
       if((targets||url||strategy!==strategies[0]||model!=='Offline only')&&!confirm('Reset deployment and repository options for offline setup?'))return;
       strategy=strategies[0];model='Offline only';targets=url='';simple=true;go(0);
     }));
     if(current&&!fixed)content.append(btn('Resume unfinished edit',()=>go(1)));
     if(fixed){
       content.append(el('h3','Fixed configuration'),el('p',fixed.scope),el('pre',fixed.preview??fixed.merge??fixed.change));
       if(fixed.merge||['udp','waft','wafgraph','wafsig','ldap'].includes(fixed.family))content.append(el('p','Recovery after creation'),el('pre',fixed.undo));
       if(fixed.family==='attach')content.append(el('p','Rollback after attachment'),el('pre',fixed.undo));
       content.append(el('p',fixed.requirement??ve107Requirement),btn('Remove fixed configuration',()=>{edits=[];discardCheck();draw()}));
       if(current)note('Your earlier draft is saved in this tab. Remove the fixed configuration to resume it.');
       next('Continue to dry run',()=>go(2));
     }else if(edits.length){
       for(const x of edits){
         const row=el('div');row.className='planRow';row.append(el('strong',x.module.toUpperCase()+' · '+x.task+' · '+x.object),
         btn('Edit',()=>{current={...x,index:edits.indexOf(x)};go(1)}),btn('Remove',()=>{const i=edits.indexOf(x);edits.splice(i,1);
           if(current?.index===i)current=null;else if(current?.index>i)current.index--;
           draw()}));content.append(row);
       }
       next('Continue to dry run',()=>go(2));
     }
     const list=new Map(catalog.map(x=>[x[0],x]));
     for(const k of levels.keys())if(!list.has(k))list.set(k,[k,'Discovered module','Configuration change']);
     const d=el('details'),area=el('textarea');area.placeholder='Paste list sys provision output only';area.rows=4;
     d.append(el('summary','Load module inventory from list sys provision'),area,btn('Read inventory',()=>{
       const v=provision(area.value);assert(v.size,'No sys provision blocks found.');levels=v;draw();
     }));content.append(d);
     if(!fixed){
     const search=field('Find a module or task','',()=>{},null,'Virtual server, APM, system…');
     const grid=el('div');grid.className='moduleGrid';
     const count=el('div');count.className='moduleCount';count.setAttribute('aria-live','polite');
     content.append(count,grid);
     const populate=()=>{
       grid.replaceChildren();
       for(const [k,label,...tasks] of list.values()){
         if(![k,label,...tasks].join(' ').toLowerCase().includes(search.value.toLowerCase().trim()))continue;
         const select=btn('',()=>{current={module:k,label,tasks,task:tasks[0],object:'',value:''};go(1)});
         const modeled=tasks.some(task=>specFor(k,task)),typed=tasks.some(task=>extensionFor(k,task)||comparisonFor(k,task));
         select.className=modeled?'canCheck':typed||k==='asm'?'canEdit':'planOnly';
         select.append(el('b',k.toUpperCase()+' · '+label),el('span',(levels.has(k)?'Level '+levels.get(k)+' · ':'')+
           (modeled?'Selected TMSH checks':typed?'Typed previews':k==='asm'?'Policy editor':'Plan only')));
         grid.append(select);
       }
       const total=grid.children.length;
       count.textContent=total+' of '+list.size+' modules';
       if(!grid.childElementCount)grid.append(el('p','No match. Load a provisioning inventory or use another module below.'));
     };
     search.oninput=populate;populate();
     content.append(btn('Another module',()=>{current={module:'other',label:'Additional module',tasks:['Configuration change'],task:'Configuration change',object:'',value:''};go(1)}));
     }
   }else if(step===1){
     const c=current;
     field('Task',c.task,task=>{
       // Defaults such as /Common/clientssl must never become a pool name.
       // Keep alternate drafts local to this edit and out of the submitted plan.
       const {module,label,tasks,index,alternatives=new Map(),...fields}=c;
       alternatives.set(c.task,fields);
       current={module,label,tasks,index,alternatives,task,object:'',value:'',...alternatives.get(task)};
       draw();
     },c.tasks);
     const spec=specFor(c.module,c.task);
     const op=extensionFor(c.module,c.task);
     const waf=c.module==='asm'&&c.task==='WAF policy';
     const fixed=ve107Form(c.module,c.task);
     if(fixed){
      const panel=el('details');panel.className='planVerify';
      panel.append(el('summary','Fixed configuration tested on both VEs'),el('p',fixed.scope),el('p',fixed.requirement??ve107Requirement),
       el('p',fixed.family==='ldap'?'Use only this fixed test. Keep directory credentials out of the plan.':fixed.family==='wafsig'?'Only the fixed JSON below is imported. Your editable WAF draft stays separate.':fixed.family==='wafgraph'?'Studio checks the transparent policy before attaching the service. Your draft stays separate.':fixed.merge?'Studio will merge only the configuration file shown here. Your editable draft stays separate.':
        'This option uses only the commands shown here. Your editable draft stays separate.'),
       el('pre',fixed.preview??fixed.merge??fixed.change),el('p',fixed.family==='attach'?'Rollback after attachment':'Recovery after creation'),el('pre',fixed.undo));
      if(fixed.separate&&!['waft','wafgraph','wafsig','ldap'].includes(fixed.family))
       panel.append(el('p','MCPD rejected creation and removal together. The lab verified removal separately after creation.'));
      if(edits.length)panel.append(el('p','Start an empty plan to review this configuration on its own.'));
      else panel.append(btn('Add fixed configuration',()=>{
       assert(view===revisionView&&current===c&&!edits.length&&ve107Proposal(fixed.rows)===fixed,
         'Reopen the task and check the fixed commands.');
       edits=[...fixed.rows];discardCheck();go(0);
      }));
      content.append(panel);
     }
     if(c.module==='vcmp')note('vCMP requires compatible physical hardware. A Virtual Edition cannot host a guest or allocate hardware slots.');
     taskComparison({module:c.module,task:c.task,content,el,drafts:declarationDrafts,work,dialog,$,download});
     const statistics=c.module==='analytics'&&c.task==='Statistics';
     if(statistics){
       // A counter interval has no device edit, inverse or approval.
       next('Return to modules',()=>{current=null;go(0)});
     }else if(waf){
       const name=work.state().doc?.policy?.name;
       note(name?'Active Studio draft · '+name:'Create a policy or open a declarative JSON file. Then return to Configure a BIG-IP.');
       const open=id=>{dialog.close();$(id).click()};
       content.append(btn('Create a policy',()=>open('chooseNew')),btn('Open policy file',()=>open('chooseFile')));
       if(!name)return;
       c.object=name;
       field('Intended deployment',c.value||'Inactive policy',v=>c.value=v,['Inactive policy','Update inactive policy','Attach at a later stage']);
       if(!c.value)c.value='Inactive policy';
     }else if(op){
       const qualified=extendedQualified(c.module,c.task);
       note(qualified?'Use Single device for a fresh review on an enrolled controller. This preview does not verify deployment or rollback.':
        'Candidate preview only. '+extensionHold(op));
       if(qualified&&moduleScoped(c.module,c.task)){
         note(moduleRequirement);
         note(moduleGuidance(c.module,c.task));
       }else if(op.requires?.length)note('Required provisioning · '+op.requires.join(', ')+' at nominal level.');
       if(c.module==='sys-file')note('The example creates a detached profile using the built-in default certificate and key. Do not attach it to a customer service. Never paste certificate contents or private keys.');
       if(c.module==='sys'&&c.task==='Logging')note('This sends appliance logs to the selected host on port 514. Use a trusted destination on an isolated network.');
       if(c.module==='sys'&&c.task==='NTP')note('Changing the time source can affect authentication and logging. Use a trusted time server.');
       if(qualified)note('Use an enrolled service that should return the same response before and after this change.');
       if(c.module==='sys'&&c.task==='DNS resolvers')note('This replaces the resolver list. Use a reachable DNS server. The controller can restore an empty list or one IPv4 resolver. Check name resolution separately.');
       if(c.module==='urldb'&&c.task==='Database settings')note('Choose false to pause automatic URL database updates. The controller checks that updates are enabled first and restores that setting on rollback.');
       if(c.module==='auth'&&c.task==='Partition')note('Only a new empty partition with the default route domain is eligible. No user, role or access settings are changed.');
       if(c.module==='cm')note('Only empty groups are covered. Membership, synchronization and failover are excluded.');
       const declaration=usesDeclaration(c);
       const save=declaration?btn('Download declaration for offline review',()=>{
         const text=previewDeclaration(c);
         assert(text&&text===preview.textContent,'Reopen this task and check the fields.');
         download('studio-review.conf',text,'text/plain');
       }):null;
       const preview=el('pre');
       preview.className='commandPreview';preview.setAttribute('aria-live','polite');
       const refresh=()=>{
         if(save)save.disabled=true;
         if(!c.object||!c.value||(op.addressLabel&&!c.address)){
           preview.textContent=declaration?'Complete the fields to preview the declaration.':'Complete the fields to preview the command.';
           return;
         }
         try{
           preview.textContent=previewDeclaration(c)??compileStep(c)??'No command is available for this task.';
           if(save)save.disabled=false;
         }
         catch(e){preview.textContent=e.message}
       };
       const update=key=>v=>{c[key]=v;invalidate();refresh()};
       if(op.singleton)c.object=op.object;
       const name=field(op.objectLabel,c.object,update('object'),null,op.object);
       name.readOnly=!!op.singleton;
       field(op.valueLabel,c.value,update('value'),null,op.value);
       if(op.addressLabel)field(op.addressLabel,c.address||'',update('address'),null,op.address);
       content.append(btn('Use example values',()=>{
         c.object=op.object;c.value=op.value;
         if(op.addressLabel)c.address=op.address;
         draw();
       }),el('h3',declaration?'Configuration file preview':'Command preview'),preview);
       if(save){
         note('This file is for offline review. Your draft has no appliance verdict or verified rollback.');
         content.append(save);
       }
       const invalidate=renderExercise({content,el,op,read:()=>({
        module:c.module,task:c.task,object:c.object,value:c.value,address:c.address
       })});
       refresh();
       if(c.module==='gtm'&&c.task==='DNS listener')content.append(listener107Panel({el,btn}));
     }else{
       if(c.label==='Additional module')field('Module identifier',c.module==='other'?'':c.module,v=>c.module=v.toLowerCase(),null,'Module name');
       if(!spec)note('Describe the change without secrets. Use the separate declaration check below to inspect configuration syntax. Deployment remains blocked.');
       field(spec?spec[0]:'Object or service',c.object,v=>c.object=v,null,spec?'/Common/shop':'Name');
       const parent=spec?.[3]==='certificate'?'/Common/default.crt':spec?.[3]==='attach-tls'?'/Common/clientssl':['client-ssl','server-ssl'].includes(spec?.[3])?'/Common/'+spec[3].replace('-',''):'';
       if(parent){
         c.value=parent;
         if(spec[3]==='certificate')note('Lab example only. Inherits /Common/clientssl and references the existing default certificate and key. Never enter private key material.');
         else if(spec[3]==='attach-tls')note('Add the client SSL profile to a TCP listener. Check its existing profiles and certificate before use.');
         else note('Inherits '+parent+'. Certificate trust, host names and TLS handshakes require separate verification. Do not enter key material.');
       }
       if(spec?.[3]==='interface')note('Create a new VLAN with an automatic tag and one untagged interface. Check the device inventory for an unused data port before applying.');
       const valueInput=field(spec?spec[1]:'Desired change',c.value,v=>c.value=v,null,spec?spec[3]==='mtu'?'1500':spec[3]==='gateway'?'203.0.113.0/24':spec[3]==='domain-id'?'82':spec[3]==='interface'?'1.1':spec[3]==='connection-limit'?'1000':spec[3]==='tag'?'100':'/Common/green':'Describe the intended result');
       if(parent)valueInput.readOnly=true;
       if(spec?.[3]==='tag')tagChoice(valueInput);
     }
     if(!statistics){
      if(spec?.[3]==='gateway'){
        field('IPv4 gateway',c.address||'',v=>c.address=v,null,'198.51.100.1');
        note('Add a VLAN and a self IP on the gateway subnet to this plan, or load a baseline during verification. Reachability is not tested.');
      }
      if(spec?.[3]==='domain-id')note('Create an empty route domain. Check the current inventory for ID conflicts.');
      if(spec?.[3]==='self-ip'){
        note('Create a self IP on a VLAN. Port lockdown is set to Allow None. No management services will be opened.');
        field('Self IPv4 / prefix',c.address||'',v=>c.address=v,null,'192.0.2.1/24');
      }
      if(spec?.[3]==='destination'){
        field('Destination IPv4',c.address||'',v=>c.address=v);
        if(c.module==='ssl')field('Client SSL profile',c.profile||'',v=>c.profile=v,null,'/Common/clientssl');
      }
      if(['members','destination'].includes(spec?.[3]))field('Service port',c.port||'',v=>c.port=v);
      declarationReview({content,module:c.module,task:c.task,el,verifier,drafts:declarationDrafts});
      const choices=edits.filter((x,i)=>i!==c.index).map(x=>x.module+' / '+x.task+' / '+x.object);
      if(c.requires&&!choices.includes(c.requires))choices.push(c.requires);
      if(choices.length)field('Depends on',c.requires||'None',v=>c.requires=v==='None'?'':v,['None',...choices]);
      next('Add to change plan',()=>{
        assert(c.object&&c.value,'Complete the object and desired change.');
        if(c.label==='Additional module')assert(/^[a-z][a-z0-9_-]{0,39}$/.test(c.module)&&c.module!=='other','Enter the module identifier.');
        const {index,alternatives,...entry}=c;compileStep(entry);
        if(index===undefined)edits.push(entry);else edits[index]=entry;
        current=null;go(0);
      });
     }
   }else if(step===2){
     const local=globalThis.document?.documentElement?.dataset?.edition==='offline';
     const fixed=ve107Proposal(edits);
     const file=fixed?.merge;
     field('Strategy (planning only)',strategy,v=>{strategy=v;model=v===strategies[2]?'Offline then isolated VE':'Offline only';draw()},local?strategies.filter(v=>v!==strategies[2]):strategies);
     if(!local&&strategy!==strategies[2])field('Verification mode',model,v=>model=v,['Offline only','Offline then isolated VE']);
     if(file)note(local?'You can preview the file and rollback here. Checking the file on a device requires an enrolled controller.':
      'Choose Single device and Offline only to preview this file, then request an MCPD check on the enrolled BIG-IP. The isolated VE transaction check cannot verify merge files.');
     else if(fixed?.family==='ldap')note('Choose Single device and Offline only for a preview. A live controller must verify the detached server. This does not check directory access.');
     else if(fixed?.family==='wafsig')note('This fixed JSON import needs an enrolled controller. Choose Single device and Offline only to preview it. The offline model covers policy removal only.');
     else if(fixed?.family==='wafgraph')note('This two-stage example requires an enrolled controller. Choose Single device and Offline only to preview the change before requesting a live review.');
     else if(fixed?.family==='attach')note(local?'Preview the attachment and its rollback here. A live review requires an enrolled controller.':
      'Choose Single device and Offline only to preview the attachment. At review, check the existing listener and iRule on the enrolled BIG-IP.');
     else note(local?'All checks run locally. Target and rollout choices are saved as planning details only.':'Every executable change requires a verified rollback. The isolated VE checks supported LTM transactions only. For live review, select Single device on an enrolled controller.');
     next('Choose targets');
   }else if(step===3){
     if(strategy==='Single device'&&livePlans?.())note('For live review, enter the enrolled BIG-IP management address. Studio checks that it matches.');
     if(strategy==='HA group')note('Enter one HA group. Peers and active roles must be independently confirmed.');
     if(strategy==='Canary'||strategy==='Rolling fleet')note('List devices in order, separated by commas. The first device is checked before proceeding.');
     field('Planned device names or groups'+(strategies.indexOf(strategy)<3?' (optional)':''),targets,v=>targets=v,null,'lab-west, app-test');
     const fixed=ve107Proposal(edits);
     if(fixed?.merge||['attach','udp','waft','wafgraph','wafsig','ldap'].includes(fixed?.family))note('Planning labels never select a live device. The enrolled controller checks the actual provisioning and object inventory before approval.');
     else note('Planning labels never select a live device. '+(model==='Offline only'?'No file or device is needed for the built-in rule check.':'Only the VE pinned at WSL startup can be validated. You must inspect and confirm it separately.'));
     next('Repository',()=>{assert(/^[\w., /:-]*$/.test(targets),'Use device labels only.');rollout(strategy,targets.split(',').map(t=>t.trim()).filter(Boolean));go(4)});
   }else if(step===4){
     field('Provider',provider,v=>provider=v,providers);
     field('Repository URL (optional)',url,v=>url=v,null,'https://git.example.org/team/config');
     field('Base branch',branch,v=>branch=v);
     field('Plan directory',directory,v=>directory=v);
     field('Authentication outside Studio',authentication,v=>authentication=v,['Credential helper','CI identity']);
     field('Required reviews',approval,v=>approval=v,['One reviewer','Two reviewers']);
     note('Leave blank for local work. Keep the exported plan private. Use customer-git.mjs from your checkout to commit a digest receipt and open a review link.');
     next('Review plan',()=>{gitSettings(provider,url,branch,directory,approval,authentication);go(5)});
   }else{
     const {changes,holds,rollbackOrder}=prepare(simple?quick:edits,levels);
     const extended=changes.some(x=>x.adapter.extension);
     const fixed=simple?null:ve107Proposal(edits);
     const qualified=()=>fixed?ve107Proposal(edits)===fixed&&ve107Levels(levels,fixed)&&
      (fixed.merge||fixed.preview?changes.length===1&&changes[0].preview===(fixed.preview??fixed.merge)&&changes[0].command===null:fixed.change===batch):
      !extended||(changes.length===1&&extendedQualified(changes[0].module,changes[0].task));
     if(model!=='Offline only'&&changes.some(x=>!x.adapter.mcp.length))holds.push(extended?
      'The trusted VE check does not cover this plan. Choose Offline only to keep the preview.':
      'Use offline simulation. The trusted VE adapter accepts selected LTM and TLS listener changes only.');
     const batch=changes.map(x=>x.command).join('\n');
     const plan={schema:'studio/change-plan-v2',status:holds.length?'BLOCKED':'UNVERIFIED',rollbackRequired:true,
       strategy,mode:model,targets:targets.split(',').map(x=>x.trim()).filter(Boolean),
       repository:gitSettings(provider,url,branch,directory,approval,authentication),changes,holds,rollbackOrder,deploymentEnabled:false};
     if(practice)plan.sampleOnly=true;
     plan.rollout=rollout(strategy,plan.targets);
     const revision=JSON.stringify(plan);
     const offline=model==='Offline only';
   if((checked&&checked.revision!==revision)||(rules&&rules.revision!==revision))discardCheck();
   // The offline model has no verifier for these typed extensions. Never
   // reuse a result from a prior plan or submit just the modeled subset.
   const getEvidence=()=>extended?null:offlineEvidence(revision)||verifier.evidence(batch,revision);
   const evidence=!holds.length&&getEvidence();
     const tx=evidence?.tx;
     function saveProof(undo){
       const file=baseline,script=tx.generated_rollback.script;
       const button=btn(undo?'Save rollback commands':'Save verification report',async()=>{
         const active=()=>dialog.open&&content.contains(button);
         const current=()=>active()&&file===baseline&&getEvidence()===evidence&&evidence.tx===tx&&
           generatedRecovery(tx)&&script===tx.generated_rollback.script;
         button.disabled=true;
         try{
           if(current()){
             const verified=offlineEvidence(revision)===evidence
               ?await boundRecovery(tx,new TextDecoder('utf-8',{fatal:true}).decode(await file.arrayBuffer()),batch)
               :await verifier.bindPlan(evidence,batch,revision);
             if(verified&&current()){
               if(undo)download('rollback.tmsh',script,'text/plain');
               else download('change-review.json',JSON.stringify(evidence,null,2));
               return;
             }
           }
         }catch{
           // Replaced or unreadable local files also invalidate the prior check.
         }finally{button.disabled=false}
         if(active()){
           discardCheck();verifier.invalidate();go(5);
           $('flowError').textContent='Download stopped. Verify the current inputs and rollback again.';
         }
       });
       return button;
     }
     const constraint=combinedConstraint(tx);
     const live=livePlans?.()&&!practice&&!constraint&&!plan.repository&&!holds.length&&qualified()&&
      (simple||strategy==='Single device')&&!evidence?.waf;
     const offerLive=()=>{
       const currentRules=rules,screen=step;
       planActions(content,api,fixed?.id??batch,()=>dialog.open&&step===screen&&view===revisionView&&qualified()&&getEvidence()===evidence&&rules===currentRules&&livePlans(),
         simple?null:plan.targets[0],fixed);
     };
     const {ready,message}=simulationReview(evidence,model,changes.length);
     if(constraint)note(constraint.message);
     if(!holds.length&&(step!==5||tx)&&(step!==8||!ready)){
       const status=el('p',message);
       status.setAttribute('role',ready?'status':'alert');
       if(!ready)status.className='bad';
       content.append(status);
     }
     if(step===5){
       heading.textContent=extended?(fixed?.family==='ldap'||fixed?.merge||changes.some(usesDeclaration)?'Review proposed configuration':'Review proposed commands'):holds.length?'Resolve plan issues':offline?'Review and verify your change':'Review before trusted verification';
       if(extended){
         if(fixed){
           note(fixed.requirement??ve107Requirement);note(fixed.scope);
           note(fixed.family==='ldap'?'This preview describes the isolated test. No bind value is included. Confirm the target and deletion plan before making changes.':fixed.merge?'The lab verified restoration for this exact configuration file. Review the current target and its recovery plan before approval.':
            'The recorded restoration applies to these commands on lab copies. Review the current target and its recovery plan before approval.');
         }
         if(changes.some(x=>moduleScoped(x.module,x.task)))note(moduleRequirement);
         note('No verification has run. The offline engine cannot verify this entire plan or its rollback.');
         if(!holds.length&&!live)note('Use Single device with an enrolled controller and no repository to request a live review.');
       }else if(!holds.length)note(offline?'Verify offline checks the proposed commands against the built-in TMOS 17.5.1.6 model. No file or connection is required.':'Confirm the proposed changes, then inspect the configured lab device.');
       if(holds.length&&!extended)note('Edit the plan to resolve these issues before verification.');
       for(const reason of holds)note(reason);
       if(plan.rollout.waves.length){
         note('Proposed sequence only. No target has been contacted.');
         for(const [i,wave] of plan.rollout.waves.entries())note((i+1)+'. '+wave.stage+' - '+wave.target);
         for(const check of plan.rollout.checks)note(check);
         note('Recovery order: '+plan.rollout.recovery.join(' > '));
       }
       for(const [i,x] of changes.entries()){
         const row=el('div');row.className='planRow dependencyRow';
         if(!simple&&x.task==='Virtual server pool'){
           row.append(el('strong','Virtual server '+x.object),el('span','New default pool '+x.value));
         }else if(simple){
           const summary={
             address:x.value,members:x.value+' on port '+x.port,
             destination:x.address+':'+x.port+' to '+x.value+(x.profile?' with '+x.profile:''),
             tag:x.value==='auto'?'Automatic tag':'Tag '+x.value,'self-ip':x.address+' on '+x.value+' (allow none)',
             monitor:x.value,pool:x.value,'connection-limit':x.value==='0'?'Unlimited':x.value
           };
           row.append(el('strong',(i+1)+'. '+x.task+' '+x.object),el('span',summary[x.adapter.validation]));
         }else row.append(el('strong',(i+1)+'. '+x.key),el('span',(x.dependsOn.length?x.dependsOn.join(', ')+' → ':'')+x.value));
         content.append(row);
         if(extended&&holds.length&&i<32&&(x.preview||x.command)){
           if(x.previewFormat==='bigip.conf')note('Configuration file preview for offline review only.');
           content.append(el('pre',x.preview||x.command));
         }
         if(!simple&&x.adapter.reviewDependencies.length)note('Related configuration includes '+x.adapter.reviewDependencies.map(id=>catalog.find(c=>c[0]===id)?.[1]||id).join(', ')+'.');
       }
       if(!holds.length){
         if(simple){
           const raw=el('details');raw.append(el('summary','View TMSH'),el('pre',batch));content.append(raw);
         }else content.append(el('pre',fixed?.preview??fixed?.merge??batch));
       }
       if(fixed?.merge||['udp','waft','wafgraph','wafsig','ldap'].includes(fixed?.family))content.append(el('p','Recovery after creation'),el('pre',fixed.undo));
       if(fixed?.family==='attach')content.append(el('p','Rollback after attachment'),el('pre',fixed.undo));
       const details=el('details');details.append(el('summary','Plan JSON'),el('pre',JSON.stringify(plan,null,2)));content.append(details);
       details.append(btn('Export plan',()=>download('bigip-change-plan.json',JSON.stringify(plan,null,2))));
       if(extended){
         if(live)offerLive();
       }else if(!holds.length&&offline){
         const area=el('section');area.className='planVerify';
         if(rules){
           const report=el('section');report.className='planFindings';report.id='ruleReport';
           report.tabIndex=-1;report.setAttribute('role','status');
           const title=el('h3',rules.passed?(rules.separate?'Separate rollback required':rules.blocked?'Modeled risk blocks this change':rules.review?'Offline rules passed · Review required':'Offline rules passed'):'Offline check needs attention');
           if(!rules.passed||rules.blocked)title.className='bad';
           report.append(title,el('p',rules.passed?
            'Studio checked '+changes.length+' command'+(changes.length===1?'':'s')+' and reversed the change in a temporary model.':
            'Studio could not verify the entire change and its reversal. Review the findings or supply a configuration with the required objects.'));
           if(rules.help)report.append(el('p',rules.help),btn('Use existing configuration',()=>{optional.open=true;planFile.focus()}));
           else if(rules.blocked)report.append(el('p','The commands can be reversed in the model, but the modeled state is unsafe. Correct the risks below or load the target configuration to replace the assumptions.'));
           for(const f of rules.findings)report.append(el('p',f));
           report.append(el('p','Existing objects and their starting values are assumed. Device conflicts, live traffic and the actual rollback are unverified.'));
           const match=recordedBatch(batch);
           if(match?.kind==='change'){
             report.append(el('p','These exact commands matched a validation-only batch accepted by both lab VEs on TMOS 17.5.1.6 build 0.0.25. Your device was not contacted.'));
           }else if(changes.length===1){
             const fixture=[...editorRows,...profileRows,...routeRows].find(r=>r.kind==='change'&&r.commands.length>1&&r.commands.at(-1)===batch);
             if(fixture){
               const lab=el('details');
               lab.append(el('summary','How the lab tested this command'),
                el('p','The VEs validated this command after the setup below in one discarded transaction. The standalone command has no separate appliance result.'),
                el('pre',fixture.commands.join('\n')));
               report.append(lab);
             }
           }
           const assumptions=el('details');
           assumptions.append(el('summary','View assumed starting configuration'),el('pre',rules.original));
           report.append(assumptions);content.append(report);
           if(live&&rules.passed&&!rules.separate)offerLive();
         }
         const optional=el('details');optional.open=!!baseline;
         optional.append(el('summary',baseline?'Checking your configuration':'Optional configuration file for rollback'));
         const picker=planFile;picker.removeAttribute('aria-invalid');
         const label=el('label',baseline?'Replace configuration file':'Original BIG-IP configuration');
         label.htmlFor=picker.id;
         const hint=el('p',baseline?'Ready to check '+baseline.name+'.':'Add bigip.conf to check actual object references and generate rollback commands for that configuration.');
         hint.id='planHint';picker.setAttribute('aria-describedby',hint.id);
         area.append(label,hint,picker,el('small','Processed in this tab only. Maximum file size 32 MiB.'));
         optional.append(area);content.append(optional);
         picker.onchange=()=>{
           if(!picker.files.length)return;
           selectBaseline(picker.files[0]);draw();
           $('flowButtons').querySelector('.primary')?.focus();
         };
         if(baseline)area.append(btn('Remove file',()=>{selectBaseline(null);draw()}));
         const check=async()=>{
           if(checking)return;
           checking=true;discardCheck();
           const status=el('p','Checking configuration and rollback...');
           status.setAttribute('role','status');content.append(status);
           const controls=[...dialog.querySelectorAll('button,input')].filter(b=>!b.disabled);
           for(const b of controls)b.disabled=true;
           try{
             const file=baseline;
             const original=file?null:ruleModel(changes);
             const result=await verifier.checkPlan(file||new File([original],'temporary-model.conf'),batch);
             if(!file){
               if(baseline||!dialog.open||step!==5)return;
               const t=result.tx;
               rules={revision,original,help:modelHelp(t,changes),separate:!!combinedConstraint(t),...ruleResult(t,changes.length)};
               draw();$('ruleReport')?.focus();return;
             }
             if(practice)result.sampleOnly=true;
             if(file!==baseline||!dialog.open||step!==5)return;
             if(combinedConstraint(result.tx))result.combinedConstraint=combinedConstraint(result.tx);
             checked={file,revision,result};
             if(generatedRecovery(result.tx))go(6);
             else draw();
           }catch(error){
             $('flowError').textContent=error.message;
             if(baseline){picker.setAttribute('aria-invalid','true');picker.focus()}
           }finally{
             checking=false;status.remove();
             for(const b of controls)b.disabled=false;
           }
         };
         if(generatedRecovery(tx))next('Review rollback',()=>go(6));
         else if(rules?.passed){
           buttons.append(btn('Verify offline',check));
           next('Finish offline check',()=>dialog.close());
         }else next('Verify offline',check);
         if(tx&&!generatedRecovery(tx)){
           for(const finding of (tx.findings||[]).slice(0,4))note([finding.code,finding.message,finding.remediation].filter(Boolean).join(' '));
         }
       }else if(!holds.length){
         buttons.append(btn('Check on trusted VE',()=>{
           if(!verifier.stage(batch,revision))return;
           dialog.close();verifier.openPlan();
           const verify=$('verifyDialog');
           verify.addEventListener('close',()=>{
             if(step===5&&!dialog.open){
               if(generatedRecovery(verifier.evidence(batch,revision)?.tx))step=6;
               draw();dialog.showModal();
             }
           },{once:true});
         },!tx));
         if(generatedRecovery(tx))next('Review rollback',()=>go(6));
       }
       if(simple&&!practice)buttons.append(btn('Customize in advanced mode',advanced));
       else if(!simple)buttons.append(btn('Edit modules',()=>go(0)));
     }else if(step===6||!ready){
       if(generatedRecovery(tx)){
         heading.textContent='Review the verified rollback';
         if(!ready)note('The offline model restored the original objects. The remaining checks below still block approval.');
         if(offline&&baseline)note('Configuration checked against '+baseline.name+'.');
       }
       if(!ready&&tx?.change_report?.factors?.length){
         const fixes={
           SINGLE_BACKEND:'Review redundancy and add a healthy alternative pool member before relying on this service.',
           UNTESTED:'Include representative requests for the affected virtual servers in the traffic tests.',
           POOL_SWITCH:'Confirm the destination pool has healthy members and the expected monitor.'
         };
         const findings=el('section');findings.className='planFindings';
         findings.append(el('h3','What needs review'));
         for(const f of tx.change_report.factors){
           findings.append(el('strong',f.code),el('p',[f.reason,fixes[f.code]].filter(Boolean).join(' ')));
         }
         content.append(findings);
       }
       if(rollbackOrder.length>1)note('Restore in this order: '+[...changes].reverse().map(x=>x.object).join(' \u2192 '));
       if(generatedRecovery(tx)){
         content.append(el('pre',tx.generated_rollback.script),saveProof(true));
         const impact=el('details');
         impact.append(el('summary','Changes and risk details'),el('pre',JSON.stringify({impact:tx.changes,risk:tx.change_report?.factors,rollback:tx.rollback_gate},null,2)));
         content.append(impact,saveProof(false));
         for(const finding of (tx.findings||[]).slice(0,4))note([finding.code,finding.message,finding.remediation].filter(Boolean).join(' '));
       }
       if(live&&!ready&&generatedRecovery(tx)&&tx.change_report.decision==='REVIEW'&&offline)offerLive();
       if(ready)next('Approval');
       else next(simple?'Edit change':'Edit modules',()=>go(simple?1:0));
     }else if(step===7){
       if(plan.repository?.approval==='Two reviewers'){
         note('The exported plan requires two independent signed reviews in order. The first approval leaves the request pending. A rejection ends that receipt chain.');
       }
       heading.textContent=live?'Choose simulation or live review':'Approve the simulation?';
       if(live&&ready)offerLive();
       note('This sign-off stays in this tab. It records your review of the simulated change and rollback. It does not deploy anything.');
       for(const x of changes){
         const row=el('div');row.className='planRow dependencyRow';
         row.append(el('strong',x.task),el('span',x.object));content.append(row);
       }
       const technical=el('details');
       technical.append(el('summary','Commands and verification hashes'),el('pre',batch),el('pre',JSON.stringify(tx.change_report.sha256,null,2)));
       content.append(technical);
       if(!practice&&!constraint)technical.append(btn('Export for signed review',()=>download('bigip-change-plan.json',JSON.stringify(plan,null,2))));
       note(strategy+' · '+(targets||'Local model')+' · '+(url?approval:'Local review'));

       next('Approve simulation',()=>{
         const current=getEvidence();
         if(current!==evidence||!simulationReview(current,model,changes.length).ready){
           approved=null;go(6);return;
         }
         approved=evidence;go(8);
       });
     }else{
       heading.textContent=approved===evidence?'Simulation complete':'Review this revision again';
       note('No deployment performed by this simulation. You can keep the plan and its verified rollback for review.');
       content.append(saveProof(true),
         saveProof(false));
       if(livePlans?.())note('If you started a separate live action, open Deployment status in Studio to check the result. For a new live review, go back to Approval with a single-device plan.');
       else note('Deployment disabled. Verify the target state, live rollback and post-change readback before deploying. No post-change checks ran.');
       const execute=btn('Execute changes',()=>{});execute.disabled=true;buttons.append(execute,btn('Finish',()=>dialog.close(),true));
     }
   }
   if(edits.length||Object.keys(drafts).length){
     const discard=btn('Clear plan',()=>{if(confirm('Discard the plan in this tab?'))clear()});
     discard.className='discardPlan';buttons.append(discard);
   }
   updateLauncher();
   if(dialog.open)heading.focus();dialog.scrollTop=0;
 }
 $('configure').onclick=()=>{draw();dialog.showModal()};
 // A shortcut must never overwrite an in-progress change or advanced settings.
 function shortcut(kind){
   if(simple&&kind!=='advanced'&&goal!==kind&&step!==0){
     if(practice)selectBaseline(null);
     quick=[];approved=null;choose(kind);
   }else if(simple&&kind==='advanced'&&step>=5){
     advanced();
   }else if(step===0&&!edits.length&&!current){
     if(kind==='advanced'){simple=false;draw()}
     else if(!targets&&!url&&model==='Offline only'&&strategy===strategies[0]){simple=true;choose(kind)}
     else draw();
   }else{
     draw();
     if((kind==='advanced'&&simple)||(!simple&&kind!=='advanced')){
       $('flowError').textContent='Your current configuration is open. Finish this plan or clear it before starting another.';
     }
   }
   dialog.showModal();
 }
 $('allModules').onclick=()=>shortcut('advanced');
 $('newService').onclick=()=>shortcut('service');
 $('newNetwork').onclick=()=>shortcut('network');
 $('flowClose').onclick=()=>dialog.close();
 dialog.oncancel=e=>{if(checking)e.preventDefault()};
 window.addEventListener('beforeunload',e=>{if(edits.length||Object.keys(drafts).length){e.preventDefault();e.returnValue=true}});
 return {clear};
}
