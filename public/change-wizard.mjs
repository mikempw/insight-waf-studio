// Only registered, bounded operations can generate executable text.
// All other modules produce a planning document with an explicit hold.
export const catalog=[
 ['ltm','Local Traffic','Virtual server pool','Pool monitor','Node connection limit','TLS profile','iRule','Create virtual server','Create node','Create pool'],
 ['asm','Advanced WAF / ASM','WAF policy','Policy attachment','Signature settings'],
 ['apm','Access Policy Manager','Access profile','Access policy','AAA server','Per-request policy'],
 ['gtm','BIG-IP DNS / GTM','Wide IP','DNS pool','Data center','DNS listener'],
 ['afm','Advanced Firewall','Firewall policy','Rule list','Address list','DoS profile'],
 ['net','Network','VLAN','Self IP','Route domain','Static route','Interface'],
 ['sys','System & platform','DNS resolvers','NTP','Logging','Provisioning','Management settings'],
 ['cm','High availability & sync','Device group','Traffic group','Config sync','Failover'],
 ['auth','Identity & administration','User role','Authentication provider','Partition'],
 ['sslo','SSL Orchestrator','Topology','Service chain','Security policy'],
 ['pem','Policy Enforcement Manager','Enforcement policy','Subscriber profile'],
 ['cgnat','Carrier-grade NAT','LSN pool','Translation settings'],
 ['avr','Application Visibility & Reporting','Analytics profile','Reporting settings'],
 ['ssl','SSL profiles','Client SSL profile','Server SSL profile'],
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
 'Create node':['Node','IPv4 address','node','address'],
 'Create pool':['Pool','First node (/Partition/name)','pool','members'],
 'Virtual server pool':['Virtual server','New default pool','virtual','pool'],
 'Pool monitor':['Pool','New monitor','pool','monitor'],
 'Node connection limit':['Node','Connection limit','node','connection-limit']
};
const path=/^\/[A-Za-z0-9_-][A-Za-z0-9_.-]*(?:\/[A-Za-z0-9_-][A-Za-z0-9_.-]*)+$/;
const assert=(v,message)=>{if(!v)throw Error(message)};
export function compileStep(x){
 const spec=x.module==='ltm'&&Object.hasOwn(schema,x.task)&&schema[x.task];
 if(!spec)return null;
 assert(typeof x.object==='string'&&typeof x.value==='string','Expected text fields.');
 assert(x.object.length<=180&&path.test(x.object),'Use a full object path such as /Common/shop.');
 if(spec[3]==='address'){
   assert(x.value.split('.').length===4&&x.value.split('.').every(n=>/^(0|[1-9]\d{0,2})$/.test(n)&&+n<256),'Use a valid IPv4 address.');
   return 'create ltm node '+x.object+' address '+x.value;
 }
 assert(spec[3]==='connection-limit'?/^(0|[1-9]\d{0,9})$/.test(x.value)&&Number(x.value)<=4294967295:
   x.value.length<=180&&path.test(x.value),'Use a valid full path or an unsigned connection limit.');
 if(spec[3]==='members'){
   assert(/^[1-9]\d{0,4}$/.test(x.port)&&+x.port<=65535,'Use a service port from 1 to 65535.');
   return 'create ltm pool '+x.object+' members add { '+x.value+':'+x.port+' { } }';
 }
 return ['modify','ltm',spec[2],x.object,spec[3],x.value].join(' ');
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
 const spec=module==='ltm'&&Object.hasOwn(schema,task)?schema[task]:null;
 const modeled=!!spec;
 return {version:1,module,task,fields:spec?spec.slice(0,2).concat(spec[3]==='members'?['Service port']:[]):['Object or service','Desired change'],
   reviewDependencies:prerequisites.get(module)||[],validation:spec?spec[3]:'intent only',
   modelTargets:modeled?['17.5.1.6']:[],qualifiedVersions:[],
   rollback:modeled?'Replay generated inverse against baseline':'No verified recovery adapter',
   mcp:modeled?['bigip_lab_inspect','bigip_lab_validate_transaction']:[],apply:false};
}
export function prepare(edits,levels=new Map()){
 const holds=[],byKey=new Map(),ordered=[],seen=new Set();
 const rows=edits.map(({module,task,object,value,port,requires})=>{
   const adapter=contract(module,task),command=compileStep({module,task,object,value,port});
   const inventoryLevel=levels.get(module);
   const key=module+' / '+task+' / '+object;
   if(byKey.has(key))holds.push('Consolidate duplicate edit '+key);
   if(!command)holds.push(key+' needs a qualified adapter and recovery check.');
   if(inventoryLevel&&!['nominal','minimum','dedicated'].includes(inventoryLevel))holds.push('Check provisioning for '+module);
   const row={key,module,task,object,value,port,inventoryLevel,command,adapter,dependsOn:requires?[requires]:[]};
   byKey.set(key,row);return row;
 });
 for(const row of rows){
   const link=({members:['Create node',row.value],pool:['Create pool',row.value],monitor:['Create pool',row.object],
     'connection-limit':['Create node',row.object]})[row.adapter.validation];
   if(link){
     const key='ltm / '+link.join(' / ');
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
export const providers=['GitHub','GitHub Enterprise','GitLab','Azure DevOps','Bitbucket','Other Git'];
export function gitSettings(provider,url,branch,directory,approval,authentication){
 if(!url)return null;
 const safe=s=>typeof s==='string'&&s.length<=160&&s.split('/').every(v=>/^[a-zA-Z0-9_][\w.-]*$/.test(v)&&!v.includes('..')&&!v.endsWith('.')&&!v.endsWith('.lock'));
 assert(providers.includes(provider)&&safe(branch)&&safe(directory)&&branch!=='HEAD','Check provider, branch and relative directory.');
 assert(['One reviewer','Two reviewers'].includes(approval)&&['Credential helper','CI identity'].includes(authentication),'Check review and authentication settings.');
 return {provider,url:repository(url),branch,directory,approval,authentication};
}


export function changeWizard({$,el,work,verifier,download}){
 const dialog=$('changeFlow'),content=$('flowContent'),buttons=$('flowButtons');
 const stages=['Modules','Configure','Dry run','Targets','Repository','Review'];
 let step=0,edits=[],levels=new Map(),current=null,targets='',url='',provider='GitHub',branch='main',model='Offline only';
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
   edits=[];current=null;levels=new Map();step=0;targets=url='';branch='main';provider='GitHub';model='Offline only';
   dialog.close();content.replaceChildren();buttons.replaceChildren();
 }
 function draw(){
   content.replaceChildren();buttons.replaceChildren();$('flowError').textContent='';
   $('flowSteps').replaceChildren(...stages.map((name,i)=>{const s=el('span',(i+1)+' '+name);s.className=i===step?'here':'';return s}));
   const heading=$('flowHeading');
   heading.textContent=['What are you configuring?',current?.label||'Configure','How should we test the change?','Which devices are in scope?','Where should the plan go?','Review your change plan'][step];
   const note=t=>content.append(el('p',t));
   if(step>0)buttons.append(btn('Back',()=>go(step===2?0:step-1)));
   if(step===0){
     if(edits.length){
       for(const x of edits){
         const row=el('div');row.className='planRow';row.append(el('strong',x.module.toUpperCase()+' · '+x.task+' · '+x.object),
         btn('Edit',()=>{current={...x,index:edits.indexOf(x)};go(1)}),btn('Remove',()=>{edits.splice(edits.indexOf(x),1);draw()}));content.append(row);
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
     const grid=el('div');grid.className='moduleGrid';content.append(grid);
     const populate=()=>{
       grid.replaceChildren();
       for(const [k,label,...tasks] of list.values()){
         if(![k,label,...tasks].join(' ').toLowerCase().includes(search.value.toLowerCase().trim()))continue;
         const select=btn('',()=>{current={module:k,label,tasks,task:tasks[0],object:'',value:''};go(1)});
         select.append(el('b',k.toUpperCase()+' · '+label),el('span',(levels.has(k)?'Level '+levels.get(k)+' · ':'')+
           (k==='ltm'?'Selected TMSH checks':k==='asm'?'Policy editor':'Plan only')));
         grid.append(select);
       }
       if(!grid.childElementCount)grid.append(el('p','No match. Load a provisioning inventory or use another module below.'));
     };
     search.oninput=populate;populate();
     content.append(btn('Another module',()=>{current={module:'other',label:'Additional module',tasks:['Configuration change'],task:'Configuration change',object:'',value:''};go(1)}));
   }else if(step===1){
     const c=current;
     field('Task',c.task,t=>{c.task=t;c.object=c.value='';draw()},c.tasks);
     const spec=c.module==='ltm'&&Object.hasOwn(schema,c.task)&&schema[c.task];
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
     next('Add to change plan',()=>{
       assert(c.object&&c.value,'Complete the object and desired change.');
       if(c.label==='Additional module')assert(/^[a-z][a-z0-9_-]{0,39}$/.test(c.module)&&c.module!=='other','Enter the module identifier.');
       const {index,...entry}=c;compileStep(entry);
       if(index===undefined)edits.push(entry);else edits[index]=entry;
       current=null;go(0);
     });
   }else if(step===2){
     field('Verification mode',model,v=>model=v,['Offline only','Offline then isolated VE']);
     note('Every executable change requires a verified rollback. The isolated VE checks supported LTM transactions only. Deployment is disabled in this release.');
     next('Choose targets');
   }else if(step===3){
     field('Planned device names or groups (optional)',targets,v=>targets=v,null,'lab-west, app-test');
     note('Planning labels never select a live device. '+(model==='Offline only'?'You can work from a local export.':'Only the VE pinned at WSL startup can be validated. You must inspect and confirm it separately.'));
     next('Repository',()=>{assert(/^[\w., /:-]*$/.test(targets),'Use device labels only.');go(4)});
   }else if(step===4){
     field('Provider',provider,v=>provider=v,['GitHub','GitLab','Azure DevOps','Bitbucket','Other Git']);
     field('Repository URL (optional)',url,v=>url=v,null,'https://git.example.org/team/config');
     field('Base branch',branch,v=>branch=v);
     note('This build exports a local JSON plan. It never signs in, pushes or opens a pull request. Leave the URL blank for local-only work.');
     next('Review plan',()=>{repository(url);assert(!url||/^[\w][\w./-]*$/.test(branch)&&!branch.includes('..'),'Use a valid base branch.');go(5)});
   }else{
     const commands=[],holds=[];
     const changes=edits.map(({module,task,object,value})=>{
       const cmd=compileStep({module,task,object,value});
       const policy=module==='asm'&&task==='WAF policy'&&work.state().doc?.policy?.name===object;
       const level=levels.get(module);
       if(cmd)commands.push(cmd);
       if((!cmd&&!policy)||level==='none'||(policy&&(model!=='Offline only'||value==='Attach at a later stage')))holds.push(module.toUpperCase()+' · '+task);
       return {module,task,object,value,inventoryLevel:level,command:cmd};
     });
     const plan={schema:'studio/change-plan-v1',status:holds.length?'BLOCKED':'UNVERIFIED',rollbackRequired:true,
       mode:model,targets:targets.split(',').map(x=>x.trim()).filter(Boolean),repository:url?{provider,url:repository(url),branch}:null,changes,holds};
     note(holds.length?'Verification blocked for this combined plan. Pending support or provisioning checks for '+holds.join(', '):'Dry run pending. Load a baseline and verify the complete transaction and current Studio draft. No device changes will be applied.');
     content.append(el('pre',JSON.stringify(plan,null,2)));
     buttons.append(btn('Export plan',()=>download('bigip-change-plan.json',JSON.stringify(plan,null,2))));
     if(!holds.length)next('Open verifier',()=>{
       if(!verifier.stage(commands.join('\n')))return;
       dialog.close();$('openVerify').click();
     });
     buttons.append(btn('Modules',()=>go(0)));
   }
   if(edits.length)buttons.append(btn('Clear plan',()=>{if(confirm('Discard the plan in this tab?'))clear()}));
   if(dialog.open)heading.focus();dialog.scrollTop=0;
 }
 $('configure').onclick=()=>{draw();dialog.showModal()};
 $('flowClose').onclick=()=>dialog.close();
 window.addEventListener('beforeunload',e=>{if(edits.length){e.preventDefault();e.returnValue=true}});
 return {clear};
}
