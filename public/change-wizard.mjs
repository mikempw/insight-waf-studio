import {generatedRecovery} from './rollback-evidence.mjs';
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
   found.set(key,m[2].match(/\blevel\s+(\w+)/)?.[1]||'unspecified');
 }
 return found;
}
const schema={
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
function ipv4(value){
 return typeof value==='string'&&value.split('.').length===4&&value.split('.').every(n=>/^(0|[1-9]\d{0,2})$/.test(n)&&+n<256);
}
function servicePort(port){
 assert(typeof port==='string'&&/^[1-9]\d{0,4}$/.test(port)&&+port<=65535,'Use a service port from 1 to 65535.');
}
export function compileStep(x){
 const spec=specFor(x.module,x.task);
 if(!spec)return null;
 assert(typeof x.object==='string'&&typeof x.value==='string','Expected text fields.');
 assert(x.object.length<=180&&path.test(x.object),'Use a full object path such as /Common/shop.');
 if(spec[3]==='tag'){
   assert(/^[1-9]\d{0,3}$/.test(x.value)&&+x.value<=4094,'Use a VLAN tag from 1 to 4094.');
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
 const modeled=!!spec;
 return {version:1,module,task,fields:spec?spec.slice(0,2).concat(spec[3]==='self-ip'?['Self IPv4 / prefix']:spec[3]==='members'?['Service port']:spec[3]==='destination'?['Destination IPv4','Service port',...(module==='ssl'?['Client SSL profile']:[])]:[]):['Object or service','Desired change'],
   reviewDependencies:prerequisites.get(module)||[],validation:spec?spec[3]:'intent only',
   modelTargets:modeled?['17.5.1.6']:[],qualifiedVersions:[],
   rollback:modeled?'Replay generated inverse against baseline':'No verified recovery adapter',
   mcp:modeled&&['ltm','ssl'].includes(module)?['bigip_lab_inspect','bigip_lab_validate_transaction']:[],apply:false};
}
export function prepare(edits,levels=new Map()){
 const rowsCreated=new Set(),holds=[],byKey=new Map(),ordered=[],seen=new Set();
 if(['swg','urldb'].every(id=>edits.some(e=>e.module===id))){
   holds.push('TMOS 17.5.1.6 rejected simultaneous SWG and URL database provisioning (01071ad3). Check which features are available under the current allocation. Verify available disk before changing levels.');
 }
 const rows=edits.map(({module,task,object,value,port,address,profile,requires})=>{
   const adapter=contract(module,task),command=compileStep({module,task,object,value,port,address,profile});
   const inventoryLevel=levels.get(module==='ssl'?'ltm':module);
   const key=module+' / '+task+' / '+object;
   if(adapter.validation==='destination'&&rowsCreated.has(object))holds.push('Only one virtual server creation is allowed per path.');
   if(adapter.validation==='destination')rowsCreated.add(object);
   if(byKey.has(key))holds.push('Consolidate duplicate edit '+key);
   if(module==='ilx')holds.push('iRules LX is offline only. A workspace persisted after validate-only and discard on TMOS 17.5.1.6. Check workspace archives separately after cleanup.');
   if(!command)holds.push(key+' needs a qualified adapter and recovery check.');
   if(inventoryLevel&&!['nominal','minimum','dedicated'].includes(inventoryLevel))holds.push('Check provisioning for '+module);
   const row={key,module,task,object,value,port,address,profile,inventoryLevel,command,adapter,dependsOn:requires?[requires]:[]};
   byKey.set(key,row);return row;
 });
 for(const row of rows){
   const link=({'self-ip':['Create tagged VLAN',row.value],destination:['Create pool',row.value],members:['Create node',row.value],pool:['Create pool',row.value],monitor:['Create pool',row.object],
     'connection-limit':['Create node',row.object]})[row.adapter.validation];
   if(row.adapter.validation==='pool'){
     for(const prefix of ['ltm / Create virtual server / ','ssl / Create TLS virtual server / ']){
       const key=prefix+row.object;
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
 if(!rows.length)holds.push('Add a change first.');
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


// These checks only control local simulation sign-off. Device execution is disabled.
function simulationReview(evidence,model,count){
 const {tx,waf,recovery,device}=evidence||{};
 const block=message=>({ready:false,message:'Approval blocked. '+message});
 if(!tx)return block('Open the verifier, load a current baseline and run the entire plan for this revision.');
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
   return block('Check coverage, risk findings and the number of staged changes in the verifier. Resolve every hold and rerun the complete plan.');
 if(!device&&model==='Offline only')
   return {ready:true,message:'Offline simulation only. The inverse restored the model. No MCPD validation ran and deployment is disabled.'};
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

export function changeWizard({$,el,work,verifier,download}){
 const dialog=$('changeFlow'),content=$('flowContent'),buttons=$('flowButtons');
 const stages=['Modules','Configure','Dry run','Targets','Repository','Review','Rollback','Approval','Execution'];
 let strategy=strategies[0],directory='plans',authentication='Credential helper',approval='One reviewer',approved=null;
 let step=0,edits=[],levels=new Map(),current=null,targets='',url='',provider='GitHub',branch='main',model='Offline only';
 let simple=true,goal='',quick=[],drafts={};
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
 function go(n){step=n;draw()}
 function next(label,act=()=>go(step+1)){buttons.append(btn(label,act,true))}
 function clear(){
   verifier.detachPlan();
   strategy=strategies[0];directory='plans';authentication='Credential helper';approval='One reviewer';approved=null;
   edits=[];current=null;levels=new Map();step=0;simple=true;goal='';quick=[];drafts={};targets=url='';branch='main';provider='GitHub';model='Offline only';
   dialog.close();content.replaceChildren();buttons.replaceChildren();updateLauncher();
 }
 function draw(){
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
       l.append(input);form.append(l);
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
       ask('name','VLAN name','frontend');ask('tag','VLAN tag','100');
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
     if(!current&&!edits.length)content.append(btn('Guided tasks',()=>{
       if((targets||url||strategy!==strategies[0]||model!=='Offline only')&&!confirm('Reset deployment and repository options for offline setup?'))return;
       strategy=strategies[0];model='Offline only';targets=url='';simple=true;go(0);
     }));
     if(current)content.append(btn('Resume unfinished edit',()=>go(1)));
     if(edits.length){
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
     const search=field('Find a module or task','',()=>{},null,'Virtual server, APM, system…');
     const grid=el('div');grid.className='moduleGrid';
     const count=el('div');count.className='moduleCount';count.setAttribute('aria-live','polite');
     content.append(count,grid);
     const populate=()=>{
       grid.replaceChildren();
       for(const [k,label,...tasks] of list.values()){
         if(![k,label,...tasks].join(' ').toLowerCase().includes(search.value.toLowerCase().trim()))continue;
         const select=btn('',()=>{current={module:k,label,tasks,task:tasks[0],object:'',value:''};go(1)});
         select.className=tasks.some(task=>specFor(k,task))?'canCheck':k==='asm'?'canEdit':'planOnly';
         select.append(el('b',k.toUpperCase()+' · '+label),el('span',(levels.has(k)?'Level '+levels.get(k)+' · ':'')+
           (tasks.some(task=>specFor(k,task))?'Selected TMSH checks':k==='asm'?'Policy editor':'Plan only')));
         grid.append(select);
       }
       const total=grid.children.length;
       count.textContent=total+' of '+list.size+' modules';
       if(!grid.childElementCount)grid.append(el('p','No match. Load a provisioning inventory or use another module below.'));
     };
     search.oninput=populate;populate();
     content.append(btn('Another module',()=>{current={module:'other',label:'Additional module',tasks:['Configuration change'],task:'Configuration change',object:'',value:''};go(1)}));
   }else if(step===1){
     const c=current;
     field('Task',c.task,t=>{c.task=t;draw()},c.tasks);
     const spec=specFor(c.module,c.task);
     const waf=c.module==='asm'&&c.task==='WAF policy';
     if(waf){
       const name=work.state().doc?.policy?.name;
       note(name?'Active Studio draft · '+name:'Create a policy or open a declarative JSON file. Then return to Configure a BIG-IP.');
       const open=id=>{dialog.close();$(id).click()};
       content.append(btn('Create a policy',()=>open('chooseNew')),btn('Open policy file',()=>open('chooseFile')));
       if(!name)return;
       c.object=name;
       field('Intended deployment',c.value||'Inactive policy',v=>c.value=v,['Inactive policy','Update inactive policy','Attach at a later stage']);
       if(!c.value)c.value='Inactive policy';
     }else{
       if(c.label==='Additional module')field('Module identifier',c.module==='other'?'':c.module,v=>c.module=v.toLowerCase(),null,'Module name');
       if(!spec)note('Planning only. Record the intended outcome without passwords, tokens, keys or raw configuration. This task cannot be deployed or marked verified.');
       field(spec?spec[0]:'Object or service',c.object,v=>c.object=v,null,spec?'/Common/shop':'Name');
       field(spec?spec[1]:'Desired change',c.value,v=>c.value=v,null,spec?spec[3]==='connection-limit'?'1000':'/Common/green':'Describe the intended result');
     }
     if(spec?.[3]==='self-ip'){
       note('Create a self IP on a VLAN. Port lockdown is set to Allow None. No management services will be opened.');
       field('Self IPv4 / prefix',c.address||'',v=>c.address=v,null,'192.0.2.1/24');
     }
     if(spec?.[3]==='destination'){
       field('Destination IPv4',c.address||'',v=>c.address=v);
       if(c.module==='ssl')field('Client SSL profile',c.profile||'',v=>c.profile=v,null,'/Common/clientssl');
     }
     if(['members','destination'].includes(spec?.[3]))field('Service port',c.port||'',v=>c.port=v);
     const choices=edits.filter((x,i)=>i!==c.index).map(x=>x.module+' / '+x.task+' / '+x.object);
     if(c.requires&&!choices.includes(c.requires))choices.push(c.requires);
     if(choices.length)field('Depends on',c.requires||'None',v=>c.requires=v==='None'?'':v,['None',...choices]);
     next('Add to change plan',()=>{
       assert(c.object&&c.value,'Complete the object and desired change.');
       if(c.label==='Additional module')assert(/^[a-z][a-z0-9_-]{0,39}$/.test(c.module)&&c.module!=='other','Enter the module identifier.');
       const {index,...entry}=c;compileStep(entry);
       if(index===undefined)edits.push(entry);else edits[index]=entry;
       current=null;go(0);
     });
   }else if(step===2){
     field('Strategy (planning only)',strategy,v=>{strategy=v;model=v===strategies[2]?'Offline then isolated VE':'Offline only';draw()},strategies);
     if(strategy!==strategies[2])field('Verification mode',model,v=>model=v,['Offline only','Offline then isolated VE']);
     note('Every executable change requires a verified rollback. The isolated VE checks supported LTM transactions only. Deployment is disabled in this release.');
     next('Choose targets');
   }else if(step===3){
     if(strategy==='HA group')note('Enter one HA group. Peers and active roles must be independently confirmed.');
     if(strategy==='Canary'||strategy==='Rolling fleet')note('List devices in order, separated by commas. The first device is checked before proceeding.');
     field('Planned device names or groups'+(strategies.indexOf(strategy)<3?' (optional)':''),targets,v=>targets=v,null,'lab-west, app-test');
     note('Planning labels never select a live device. '+(model==='Offline only'?'You can work from a local export.':'Only the VE pinned at WSL startup can be validated. You must inspect and confirm it separately.'));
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
     if(model!=='Offline only'&&changes.some(x=>!x.adapter.mcp.length))holds.push('Use offline simulation. The trusted VE adapter accepts selected LTM and TLS listener changes only.');
     const batch=changes.map(x=>x.command).join('\n');
     const plan={schema:'studio/change-plan-v2',status:holds.length?'BLOCKED':'UNVERIFIED',rollbackRequired:true,
       strategy,mode:model,targets:targets.split(',').map(x=>x.trim()).filter(Boolean),
       repository:gitSettings(provider,url,branch,directory,approval,authentication),changes,holds,rollbackOrder,deploymentEnabled:false};
     plan.rollout=rollout(strategy,plan.targets);
     const revision=JSON.stringify(plan);
     const evidence=!holds.length&&verifier.evidence(batch,revision);
     const tx=evidence?.tx;
     const {ready,message}=simulationReview(evidence,model,changes.length);
     if(!holds.length&&(step!==5||tx)&&(step!==8||!ready)){
       const status=el('p',message);
       status.setAttribute('role',ready?'status':'alert');
       if(!ready)status.className='bad';
       content.append(status);
     }
     if(step===5){
       if(simple)note('Offline only. No device will be contacted. Check these objects in creation order.');
       if(!tx&&!simple)note(holds.length?'Combined plan blocked. Resolve each item before verification.':'Check the proposed order, then load a baseline in the verifier. Return here after running the entire batch.');
       for(const reason of holds)note(reason);
       if(plan.rollout.waves.length){
         note('Proposed sequence only. No target has been contacted.');
         for(const [i,wave] of plan.rollout.waves.entries())note((i+1)+'. '+wave.stage+' - '+wave.target);
         for(const check of plan.rollout.checks)note(check);
         note('Recovery order: '+plan.rollout.recovery.join(' > '));
       }
       for(const [i,x] of changes.entries()){
         const row=el('div');row.className='planRow dependencyRow';
         if(simple){
           const summary={
             address:x.value,members:x.value+' on port '+x.port,
             destination:x.address+':'+x.port+' to '+x.value+(x.profile?' with '+x.profile:''),
             tag:'Tag '+x.value,'self-ip':x.address+' on '+x.value+' (allow none)',
             monitor:x.value,pool:x.value,'connection-limit':x.value==='0'?'Unlimited':x.value
           };
           row.append(el('strong',(i+1)+'. '+x.task+' '+x.object),el('span',summary[x.adapter.validation]));
         }else row.append(el('strong',(i+1)+'. '+x.key),el('span',(x.dependsOn.length?x.dependsOn.join(', ')+' → ':'')+x.value));
         content.append(row);
         if(!simple&&x.adapter.reviewDependencies.length)note('Review related modules: '+x.adapter.reviewDependencies.join(', '));
       }
       if(!holds.length){
         if(simple){
           const raw=el('details');raw.append(el('summary','View TMSH'),el('pre',batch));content.append(raw);
         }else content.append(el('pre',batch));
       }
       const details=el('details');details.append(el('summary','Plan JSON'),el('pre',JSON.stringify(plan,null,2)));content.append(details);
       buttons.append(btn('Export plan',()=>download('bigip-change-plan.json',JSON.stringify(plan,null,2))));
       if(!holds.length){
         buttons.append(btn(simple?'Verify against a configuration':'Open verifier',()=>{
           if(!verifier.stage(batch,revision))return;
           dialog.close();verifier.openPlan();
           const verify=$('verifyDialog');
           verify.addEventListener('close',()=>{if(step===5&&!dialog.open){draw();dialog.showModal()}},{once:true});
         },!tx));
         if(!simple||tx)next('Review rollback');
       }
       buttons.append(simple?btn('Customize in advanced mode',advanced):btn('Modules',()=>go(0)));
     }else if(step===6||!ready){
       if(ready)note('Review the generated inverse below.');
       note('Recovery order: '+rollbackOrder.join(' → '));
       if(tx)content.append(el('pre',JSON.stringify({status:tx.status,impact:tx.changes,risk:tx.change_report?.factors,rollback:tx.rollback_gate},null,2)),
         el('pre',tx.generated_rollback?.script||'No reverse script'));
       if(ready)next('Approval');
       else next('Return to review',()=>go(5));
     }else if(step===7){
       if(plan.repository?.approval==='Two reviewers'){
         note('The exported plan requires two independent signed reviews in order. The first approval leaves the request pending. A rejection ends that receipt chain.');
       }
       note('Local simulation sign-off only. To request a separate signed review, export this revision and run review-plan.mjs with the original and fresh baselines. A signed receipt cannot enable deployment.');
       buttons.append(btn('Export for signed review',()=>download('bigip-change-plan.json',JSON.stringify(plan,null,2))));
       note(strategy+' · '+(targets||'Local model')+' · '+(url?approval:'Local review'));
       content.append(el('pre',batch),el('pre',JSON.stringify(tx.change_report.sha256,null,2)));
       next('Approve simulation',()=>{
         const current=verifier.evidence(batch,revision);
         if(current!==evidence||!simulationReview(current,model,changes.length).ready){
           approved=null;go(6);return;
         }
         approved=evidence;go(8);
       });
     }else{
       note(approved===evidence?'Simulation reviewed. No deployment performed.':'Review this revision again.');
       note('Deployment disabled. Independent approval, fresh device drift checks, verified restore and post-change readback are unavailable. No post-change checks ran.');
       const execute=btn('Execute changes',()=>{});execute.disabled=true;buttons.append(execute,btn(simple?'Guided tasks':'Modules',()=>go(0)));
     }
   }
   if(edits.length||Object.keys(drafts).length)buttons.append(btn('Clear plan',()=>{if(confirm('Discard the plan in this tab?'))clear()}));
   updateLauncher();
   if(dialog.open)heading.focus();dialog.scrollTop=0;
 }
 $('configure').onclick=()=>{draw();dialog.showModal()};
 // A shortcut must never overwrite an in-progress change or advanced settings.
 function shortcut(kind){
   if(simple&&kind!=='advanced'&&goal!==kind&&step!==0){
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
 window.addEventListener('beforeunload',e=>{if(edits.length||Object.keys(drafts).length){e.preventDefault();e.returnValue=true}});
 return {clear};
}
