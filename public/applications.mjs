import {applicationPlan,assess,compareApps,draft,emptyBase,inventory,options,sampleConfig} from './application-model.mjs';
import {providers,strategies} from './change-wizard.mjs';
import {planActions} from './plan-actions.mjs';

const steps=['Application','Connectivity','Security','Delivery','Verify','Review'];
const views=['Guided','Technical','Expert'];
const labelFor=app=>app.vip?app.vip+':'+app.port:'Other listener';
const json=value=>JSON.stringify(value,null,2);
const list=items=>items.join(', ')||'None listed';
// Explain existing holds only. The typed plan and the controller still decide
// whether the user can request a live review.
export function applicationLiveLimits(d,plan,result){
 const reasons=[];
 if(!plan.typed){
  if(d.app)reasons.push('adding members to an existing pool');
  else{
   if(d.kind==='HTTP')reasons.push('the HTTP listener profile');
   if(d.members.length>1)reasons.push('multiple backends in one pool');
   if(d.monitor!=='none')reasons.push('a health monitor in the pool creation command');
   if(d.balance!=='round-robin')reasons.push('a custom load balancing mode');
  }
  if(!reasons.length)reasons.push('the generated service commands');
 }
 const messages=[];
 if(reasons.length)messages.push('Live application deployment does not support '+new Intl.ListFormat('en',{type:'disjunction'}).format(reasons)+'. Keep the protections and redundancy your service needs. You can simulate and export this plan.');
 if(plan.intents.length)messages.push('The requested security attachments still need a verified recovery path.');
 if(d.useGit)messages.push('This plan requires a Git review. Export the plan for your repository workflow.');
 if(result){
  if(!result.rollback)messages.push('Offline rollback is unverified. Check the starting configuration and recovery findings.');
  if(!result.route)messages.push('The client route is unconfirmed. Check the listener, pool and test request.');
  if(result.tx.change_report?.decision==='BLOCK')messages.push('Resolve the blocking findings in the offline review.');
 }
 return messages;
}
export function applications({$,el,download,verifier,api,livePlans,offlineEdition}){
 const dialog=$('applicationDialog');
 let d,step=0,view='Guided',result=null,complete=false,screen='editor',epoch=0,busy=false;
 let file=null,comparison=null,source=null,body,foot,alert;
 const element=(tag,text,cls)=>{const n=el(tag,text);if(cls)n.className=cls;return n};
 const box=cls=>element('div','',cls);
 const note=(text,cls='')=>element('p',text,cls);
 function button(label,run,cls=''){
  const node=element('button',label,cls);node.type='button';
  node.onclick=async()=>{
   if(busy)return;
   try{await run()}catch(e){fail(e)}
  };
  return node;
 }
 function fail(e){
  if(Number.isInteger(e.step)&&step!==e.step){step=e.step;draw()}
  alert.textContent=e.message||'Check your settings and try again.';
  alert.hidden=false;
  const input=body.querySelector('[data-field="'+e.field+'"]');
  if(input){input.setAttribute('aria-invalid','true');input.focus()}
  else alert.focus();
 }
 function invalidate(){
  result=null;complete=false;epoch++;
  if(alert)alert.hidden=true;
 }
 function home(){
  $('startApp').textContent=d?'Resume '+(d.name||'application')+' →':'Publish an application →';
  $('newService').title=file?file.apps.length+' imported virtual servers':'Open application inventory';
 }
 function clear(){
  epoch++;busy=false;d=file=comparison=source=result=null;step=0;complete=false;view='Guided';
  dialog.close();dialog.replaceChildren();home();
 }
 function show(where){
  screen=where;
  if(!dialog.open)dialog.showModal();
  draw();
 }
 function leave(){dialog.close();home()}
 dialog.oncancel=e=>{if(busy)e.preventDefault()};
 dialog.onclose=()=>{if(!dialog.open){epoch++;home()}};
 function begin(app=null){
  if(d&&!confirm('Replace this application draft? The imported inventory will stay in this tab.'))return;
  invalidate();d=draft(app);source=app?file:null;step=app?1:0;home();show('editor');
 }
 function resume(){if(d)show('editor');else begin()}
 function go(n){step=n;draw()}
 function field(parent,key,label,opts={}){
  const wrap=element('label',label,'appField');
  const input=el(opts.values?'select':'input');
  const obj=opts.obj||d,prop=opts.prop||key;
  if(opts.values){
   for(const item of opts.values)input.append(new Option(item,item));
  }else{
   input.type='text';input.autocomplete='off';input.spellcheck=false;
   input.maxLength=opts.max||160;input.placeholder=opts.example||'';
   if(opts.number)input.inputMode='numeric';
  }
  input.setAttribute('aria-label',label);input.dataset.field=key;input.value=obj[prop];input.disabled=!!opts.lock;
  input[opts.values?'onchange':'oninput']=()=>{
   obj[prop]=input.value;input.removeAttribute('aria-invalid');invalidate();
   opts.change?.();
  };
  wrap.append(input);parent.append(wrap);return input;
 }
 function toggle(parent,key,title,help){
  const line=element('label','','appOption'),check=el('input');check.type='checkbox';check.checked=d[key];
  check.setAttribute('aria-label',title);
  check.onchange=()=>{d[key]=check.checked;invalidate();if(key==='tls'&&['80','443'].includes(d.port))d.port=d.tls?'443':'80';draw()};
  const copy=el('span');copy.append(el('strong',title),el('small',help));line.append(check,copy);parent.append(line);
 }
 function details(parent,title,text){
  const wrap=el('details');wrap.append(el('summary',title),el('pre',text));parent.append(wrap);
 }
 function grid(parent=body){const g=box('appGrid');parent.append(g);return g}
 function group(title,help){
  const block=box('appBlock');block.append(el('h3',title));if(help)block.append(note(help));body.append(block);return block;
 }
 function lock(state){
  busy=state;
  for(const node of dialog.querySelectorAll('button,input,select')){
   if(state&&!node.disabled){node.dataset.appBusy='1';node.disabled=true}
   else if(!state&&node.dataset.appBusy){node.disabled=false;delete node.dataset.appBusy}
  }
 }
 async function action(text,work,apply){
  const id=++epoch;
  lock(true);alert.hidden=false;alert.textContent=text;alert.className='appNote';
  try{
   const value=await work();
   if(id!==epoch)return;
   lock(false);apply(value);draw();
  }catch(e){
   if(id===epoch){lock(false);alert.className='appError';fail(e)}
  }
 }
 async function loadConfig(input){
  if(!input.size||input.size>33554432)throw Error('Choose a UTF-8 configuration up to 32 MiB.');
  const text=new TextDecoder('utf-8',{fatal:true}).decode(await input.arrayBuffer());
  const inv=await verifier.inspect(0,text,'');
  if(inv.status!=='LOADED'||!inv.baseline_objects)throw Error('Choose a readable bigip.conf containing BIG-IP objects.');
  const apps=inventory(text);
  return {name:input.name,text,apps,version:inv.version||inv.target_version,count:inv.baseline_objects,
   expected:inv.inventory?.['ltm virtual']||0};
 }
 function upload(parent,label,apply){
  const wrap=element('label',label,'appField appUpload'),input=el('input');input.type='file';
  input.onchange=()=>{const f=input.files[0];input.value='';if(f&&!busy)action('Reading local objects…',()=>loadConfig(f),apply)};
  wrap.append(input);parent.append(wrap);
 }
 function importScreen(){
  body.append(note('Browse virtual servers and their dependencies. Files stay in this tab. Runtime health is unknown without device telemetry.'));
  const files=grid();
  upload(files,screen==='compare'?'Original configuration':'Open bigip.conf',v=>{file=v;comparison=null});
  if(screen==='compare')upload(files,'Proposed configuration',v=>{comparison=v});
  else files.append(button('Explore sample inventory',()=>action('Loading sample…',()=>loadConfig(new File([sampleConfig],'sample.conf')),v=>{file=v;comparison=null})));
  if(file||comparison)foot.append(button('Clear files',()=>{
   if(source&&!confirm('Also discard the application draft that uses an imported file?'))return;
   if(source){d=source=null;invalidate();home()}
   file=comparison=null;draw();
  }));
  if(file)body.append(note(file.name+' · '+file.count+' objects · '+file.apps.length+' virtual server'+(file.apps.length===1?'':'s'),'appNote'));
  for(const row of [file,screen==='compare'?comparison:null])if(row&&row.expected!==row.apps.length)
   body.append(note('Some virtual servers in '+row.name+' could not be displayed. Compare the original files before relying on this view.','appError'));
  if(screen==='compare'){
   body.append(note('This view compares IPv4 listeners, default pools, member addresses, monitors and selected profile, rule and policy references. It cannot detect changes inside policies, profiles or scripts.'));
   if(comparison)body.append(note(comparison.name+' · '+comparison.count+' objects · '+comparison.apps.length+' virtual servers','appNote'));
   if(file&&comparison){
    const diff=compareApps(file.apps,comparison.apps);
    body.append(el('h3',diff.length+' application differences'));
    for(const row of diff.slice(0,150)){
     const block=group(row.status+' · '+row.name,row.fields.join(', '));
     const beforeAfter=grid(block);
     for(const [title,item] of [['Original',row.old],['Proposed',row.next]]){
      const part=box();part.append(el('strong',title));
      if(!item)part.append(note('Absent'));
      else part.append(el('pre',json(row.fields.length?Object.fromEntries(row.fields.map(k=>[k,item[k]])):item)));
      beforeAfter.append(part);
     }
    }
    if(diff.length>150)body.append(note('Showing the first 150 differences. Narrow the file scope to inspect the rest.'));
   }
   foot.append(button('Browse original',()=>show('inventory')));return;
  }
  if(!file)return;
  foot.append(button('Compare configurations',()=>show('compare')));
  if(!file.apps.length){body.append(note('No supported virtual servers found. You can still verify a new application against this file.'));return}
  const search=el('input');search.type='search';search.placeholder='Search by virtual server, IP or pool';search.setAttribute('aria-label',search.placeholder);
  const rows=box('appRows');body.append(search,rows);
  function filter(){
   rows.replaceChildren();
   const matches=file.apps.filter(a=>[a.name,a.vip,a.pool].join(' ').toLowerCase().includes(search.value.toLowerCase()));
   if(!matches.length)rows.append(note('No matching virtual servers.'));
   if(matches.length>100)rows.append(note('Showing the first 100 results. Refine the search to see more.'));
   for(const app of matches.slice(0,100)){
    const card=box('appCard'),info=box();
    info.append(el('strong',app.name),note(labelFor(app)+' · '+(app.pool||'No default pool')+' · '+app.members.length+' members'),
     note('Client TLS '+(app.tls.length?'referenced':'unconfirmed')+' · WAF enforcement unknown · Health unknown'));
    const deps=el('details');deps.append(el('summary','Dependencies and impact'));
    deps.append(note('Monitor · '+(app.monitor||'Unknown')),note('Profiles · '+list(app.profiles)),note('Policies · '+list(app.policies)),note('Rules · '+list(app.rules)));
    for(const m of app.members)deps.append(note(m.node+' · '+(m.address||'Unknown')+':'+m.port));
    info.append(deps);
    if(app.shared>1)info.append(note('This pool serves '+app.shared+' virtual servers. Check every listener.','appWarn'));
    card.append(info);
    if(app.editable)card.append(button('Add backend',()=>begin(app),'primary'));
    else info.append(note('Editing requires a TCP IPv4 listener and a resolved pool with named IPv4 members.'));
    rows.append(card);
   }
  }
  search.oninput=filter;filter();
 }
 function application(){
  body.append(note(d.app?'Editing '+d.app.name+' from '+source.name+'. The existing listener and pool stay in place.':'Give the service a name. Studio will derive the node, pool and virtual server names.'));
  const g=grid();
  field(g,'name','Application name',{example:'shop',lock:!!d.app});
  field(g,'owner','Application owner (optional)',{example:'Commerce team'});
  field(g,'environment','Environment',{values:['Development','Test','Staging','Production']});
  field(g,'visibility','Audience',{values:['Internal','Public']});
  field(g,'kind','Application type',{values:['HTTP','TCP'],lock:!!d.app});
  field(g,'hostname','Hostname (optional)',{example:'shop.example.com'});
  body.append(note('Owner, environment and audience describe this plan. Hostnames do not create DNS records or expose the service.'));
 }
 function connectivity(){
  const g=grid();
  field(g,'vip','Virtual server IPv4',{example:'192.0.2.10',lock:!!d.app});
  field(g,'port','Listening port',{number:true,lock:!!d.app});
  const block=group('Backends',d.app?'These new members join '+d.app.pool+'. Existing members are preserved.':'Use at least two different backend addresses for redundancy.');
  if(d.app){
   for(const member of d.app.members)block.append(note(member.node+' · '+member.address+':'+member.port));
   if(d.app.shared>1)block.append(note('This pool is shared by '+d.app.shared+' virtual servers. Other listeners need separate traffic checks.','appWarn'));
  }
  d.members.forEach((obj,i)=>{
   const row=box('appMember');
   field(row,'ip'+i,'Backend '+(i+1)+' IPv4',{obj,prop:'address',example:'192.0.2.'+(20+i)});
   field(row,'port'+i,'Backend '+(i+1)+' port',{obj,prop:'port',number:true});
   if(d.members.length>1){
    const remove=button('Remove',()=>{d.members.splice(i,1);invalidate();draw()});
    remove.setAttribute('aria-label','Remove backend '+(i+1));row.append(remove);
   }
   block.append(row);
  });
  if(d.members.length<16)block.append(button('Add backend',()=>{
   d.members.push({address:'',port:d.members.at(-1).port});invalidate();draw();
   body.querySelector('[data-field="ip'+(d.members.length-1)+'"]').focus();
  }));
  if(!d.app){
   const config=grid(block);
   field(config,'monitor','Health monitor',{values:['tcp','http','https','custom HTTP','none'],change:draw});
   field(config,'balance','Load balancing',{values:['round-robin','least-connections-member']});
   if(d.monitor==='custom HTTP'){
    field(block,'healthPath','HTTP health check path',{example:'/health'});
    block.append(note('Studio can generate the monitor. Confirm the HTTP response on a live service before approval.','appWarn'));
   }
  }
  const probe=group('Test a client request','Studio simulates a new connection to the listener and checks that rollback restores the original path. No packets are sent.');
  const test=grid(probe);field(test,'source','Client IPv4');
  if(d.kind==='HTTP')field(test,'uri','Request path');
  if(view!=='Guided'||d.sourcePort||d.method!=='Route only'){
   field(test,'sourcePort','Client port (optional)',{number:true});
   if(d.kind==='HTTP')field(test,'method','Test method',{values:['Route only','GET','HEAD','POST','PUT','PATCH','DELETE']});
  }
  if(view!=='Guided')probe.append(note('The request models the default route. Monitor state, TLS negotiation and individual member health require a live check.'));
 }
 function security(){
  if(!d.app){
   toggle(body,'tls','Enable client TLS','Use an existing client SSL profile. The default listening port changes between 80 and 443.');
   if(d.tls)field(body,'profile','Client SSL profile');
  }else body.append(note('Existing profiles · '+list(d.app.profiles)));
  const security=group('Additional protections','These options create review requests. The wizard holds the plan until the requested policy attachments can be verified. No partial deployment is offered.');
  for(const [key,label,module] of options){
   toggle(security,key,label,module+' · Planning only');
   if(d[key])field(security,key+'Name',label+' path (optional)',{example:'/Common/policy'});
  }
  security.append(button('Open WAF policy builder',()=>{leave();$('chooseNew').click()}));
 }
 function delivery(){
  const block=group('Starting configuration','Choose a local file to check actual object references or use an empty model to design a new service.');
  block.append(note(source?source.name+' · '+source.count+' objects':'Empty model · TMOS 17.5.1.6','appNote'));
  if(!d.app){
   upload(block,'Use a configuration file',f=>{source=f;invalidate()});
   if(file&&source!==file)block.append(button('Use '+file.name,()=>{source=file;invalidate();draw()}));
   if(source)block.append(button('Use empty model',()=>{source=null;invalidate();draw()}));
  }
  const deploy=group('Delivery strategy','Every plan starts with offline verification. Live changes require a qualified operation and a fresh target review.');
  field(deploy,'strategy','Strategy',{values:strategies,change:draw});
  if(strategies.indexOf(d.strategy)>=3)field(deploy,'targets',d.strategy==='Single device'?'Management IPv4':'Targets in order, separated by commas');
  if(d.strategy==='Single device'){
   try{
    const plan=applicationPlan({...d,strategy:'Offline simulation',useGit:false});
    for(const message of applicationLiveLimits(d,plan))deploy.append(note(message,'appWarn'));
   }catch{ /* Full validation runs before leaving Delivery. */ }
  }
  if(strategies.indexOf(d.strategy)>3)deploy.append(note('Planning only. This controller cannot execute group deployments.','appWarn'));
  if(d.strategy==='Trusted sandbox VE')deploy.append(note('A supported batch can be opened in Change verification for a separate validation-only check. Sign in to the connected edition to contact the sandbox.'));
  toggle(body,'useGit','Prepare a Git review','Include repository settings in the plan export. Pushing and merging happen in your Git workflow.');
  if(d.useGit){
   const settings=grid();
   field(settings,'provider','Provider',{values:providers});field(settings,'url','HTTPS repository URL',{example:'https://git.example.com/team/config'});
   field(settings,'branch','Branch');field(settings,'directory','Directory');
   field(settings,'approval','Required reviews',{values:['One reviewer','Two reviewers']});
   field(settings,'authentication','Authentication',{values:['Credential helper','CI identity']});
  }
 }
 function topology(plan){
  const block=group('Application path',d.environment+' · '+d.visibility+' · '+plan.modules.join(' + '));
  const route=box('appPath');
  for(const [title,caption] of [['Client',d.source],['Listener',d.vip+':'+d.port],['Pool',plan.pool],['Backends',((d.app?.members.length||0)+d.members.length)+' configured']]){
   const part=box();part.append(el('small',title),el('strong',caption));route.append(part);
  }
  block.append(route);
  if(d.tls)block.append(note('Client TLS · '+d.profile));
  if(d.app)block.append(note('Existing pool · '+d.app.members.length+' members · '+d.app.shared+' linked virtual servers'));
  for(const m of d.members)block.append(note('+ Backend '+m.address+':'+m.port));
  if(!d.app)block.append(note('Monitor · '+d.monitor+'   /   Balancing · '+d.balance));
  if(view!=='Guided')block.append(note('Listener · '+plan.vs+'   /   '+d.kind+'   /   '+(d.hostname||'No hostname')));
 }
 function exportPlan(plan){
  const {app,...settings}=d;
  if(settings.monitor!=='custom HTTP')delete settings.healthPath;
  if(!settings.useGit)for(const k of ['url','branch','directory','provider','approval','authentication'])delete settings[k];
  for(const [k] of options)if(!d[k])delete settings[k+'Name'];
  if(!d.tls)delete settings.profile;
  if(!plan.targets.length||strategies.indexOf(d.strategy)<3)delete settings.targets;
  download('application-plan.json',json({schema:'studio/application-plan-v1',application:settings,
   baseline:source?'Local configuration':'Empty model',delivery:plan.delivery,repository:plan.git,
   protections:plan.intents,dependencies:plan.modules,proposed:plan.batch,request:plan.flow,
   offline:result?{status:result.tx.status,modeledRoute:result.route,rollbackVerified:result.rollback,sha256:result.tx.change_report?.sha256}:null,
   simulationComplete:complete,authorized:false}));
 }
 function findings(plan){
  const {tx,ready,rollback,route}=result;
  const findings=group(ready?'Offline review passed':'Review required',source?'Checked against '+source.name:'Checked against an empty model. Verify conflicts against the target before deployment.');
  findings.classList.add(ready?'appSuccess':'appCaution');findings.tabIndex=-1;
  const line=(title,ok,detail)=>{
   const row=box('appCheck');row.append(el('strong',title),element('span',detail,ok?'appGood':'appIssue'));findings.append(row);
  };
  line(plan.intents.length?'Service commands only':'Configuration',tx.forward_status==='PASS',tx.forward_status||tx.status);
  line('Client request',route,route?'Reached '+plan.pool:'Route unconfirmed');
  line('Rollback',rollback,rollback?'Restored in model':'Unverified');
  if(d.app?.shared>1)findings.append(note('This update affects a shared pool. Only the selected listener has a traffic case.'));
  for(const f of [...(tx.findings||[]),...(tx.change_report?.factors||[])].slice(0,12)){
   findings.append(note([f.code,f.message||f.reason,f.remediation].filter(Boolean).join(' · ')));
  }
  if(!ready&&!plan.intents.length){
   if(tx.flow?.review&&d.kind==='HTTP'&&d.method!=='Route only')findings.append(note('The model needs a separate check of HTTP method handling. Verify the response with a representative request on the real service.'));
   for(const warning of tx.flow?.after?.warnings||[])findings.append(note(warning));
   const single=tx.change_report?.factors?.some(f=>f.code==='SINGLE_BACKEND');
   findings.append(button(single?'Fix redundancy':'Edit connectivity',()=>{
    if(single&&d.members.length===1){d.members.push({address:'',port:d.members[0].port});invalidate()}
    go(1);
    if(single)body.querySelector('[data-field="ip1"]')?.focus();
   }),button('Check baseline',()=>go(3)));
  }
  if(rollback){
   details(findings,'Rollback commands',tx.generated_rollback.script);
   if(!plan.intents.length)findings.append(button('Save rollback commands',()=>download('application-rollback.tmsh',tx.generated_rollback.script,'text/plain')));
  }
  if(view!=='Guided')details(findings,'Modeled request and rollback path',json(tx.flow||{}));
  if(view==='Expert')details(findings,'Verification report',json(tx.change_report||{}));
  findings.append(note('Offline checks cover the modeled configuration and route. Live traffic, policy enforcement and appliance rollback require separate checks.'));
 }
 function summary(plan){
  topology(plan);
  if(plan.intents.length){
   const holds=group('Pending security work','The command preview covers the LTM service only. The following requests still need a verified attachment and recovery path.');
   holds.classList.add('appCaution');
   for(const req of plan.intents)holds.append(note(req.label+' · '+(req.reference||'New policy requested')));
   holds.append(button('Review protections',()=>go(2)));
  }
  const delivery=group(d.strategy,plan.delivery.waves.map(w=>w.stage+' · '+w.target).join(' → '));
  delivery.append(note('Baseline · '+(source?.name||'Empty model')+'   /   Client · '+plan.flow.source+'   /   '+(d.owner||'No owner assigned')));
  if(plan.git)delivery.append(note([plan.git.provider,plan.git.url,plan.git.branch,plan.git.directory,plan.git.approval].join(' · ')));
  if(view==='Expert')delivery.append(el('pre',plan.batch));
  else details(delivery,'View TMSH',plan.batch);
  if(view!=='Guided')details(delivery,'Delivery plan JSON',json(plan.delivery));
  delivery.append(button('Export review plan',()=>exportPlan(plan)));
 }
 function review(){
  const plan=applicationPlan(d);
  if(result)findings(plan);
  summary(plan);
  if(!result){
   foot.append(button('Verify offline',()=>action('Verifying configuration, client route and rollback…',async()=>{
    if(source&&!/^#TMSH-VERSION:\s*17\.5\.1\.6\s*$/m.test(source.text))
     throw Error('Use a configuration with the original TMOS 17.5.1.6 version header. Check the file on Delivery.');
    return assess(plan,source?.text||emptyBase,verifier.inspect);
   },value=>{result=value}),'primary'));
   return;
  }
  if(d.strategy==='Trusted sandbox VE'){
   if(offlineEdition||!plan.typed||plan.intents.length||!result.rollback||!result.route)
    body.append(note('Trusted review requires a supported transaction with verified recovery in the connected edition.','appWarn'));
   else body.append(button('Open trusted verification',()=>{
    if(verifier.stage(plan.batch,JSON.stringify(plan))){
     const revision=epoch;
     leave();verifier.openPlan();
     $('verifyDialog').addEventListener('close',()=>{
      if(d&&step===4&&epoch===revision+1&&!dialog.open)show('editor');
     },{once:true});
    }
   }));
  }
  if(d.strategy==='Single device'){
   if(!plan.typed||plan.intents.length||plan.git||!result.rollback||!result.route||result.tx.change_report?.decision==='BLOCK'){
    body.append(note('Live deployment is unavailable for this plan.','appWarn'));
    for(const message of applicationLiveLimits(d,plan,result))body.append(note(message,'appWarn'));
   }
   else if(!livePlans())body.append(note('Sign in to the connected controller as an administrator for live review.','appWarn'));
   else{
    const checked=result,revision=epoch;
    planActions(body,api,plan.batch,()=>dialog.open&&screen==='editor'&&step===4&&result===checked&&revision===epoch&&livePlans(),plan.targets[0]);
   }
  }
  if(result.ready)foot.append(button('Review simulation',()=>go(5),'primary'));
  else foot.append(button('Review settings',()=>go(plan.intents.length?2:1)));
 }
 function approve(){
  if(!result?.ready){go(4);return}
  const plan=applicationPlan(d);
  body.append(note(complete?'Simulation complete. The simulation did not send commands to a device.':'This confirms the simulation only. Device changes require a separate target review.','appNote'));
  if(livePlans())body.append(note('If you started a separate live action, open Deployment status in Studio to check the result.'));
  summary(plan);
  const back=group('Verified rollback','The offline engine restored the starting configuration and the original connection path.');
  back.append(el('pre',result.tx.generated_rollback.script));
  if(!complete)foot.append(button('Approve simulation',()=>{complete=true;draw()},'primary'));
  else foot.append(button('Finish',leave,'primary'));
 }
 function reviewDraft(){
  if(!d){show('inventory');return}
  try{applicationPlan(d);step=4;show('editor')}
  catch(e){step=e.step??0;show('editor');fail(e)}
 }
 function editor(){
  const stepsRow=box('appSteps');stepsRow.setAttribute('aria-label','Application progress');
  steps.forEach((title,i)=>{
   const item=button((i+1)+' '+title,()=>go(i),i===step?'active':i<step?'done':'');
   item.disabled=i>=step;if(i===step)item.setAttribute('aria-current','step');
   stepsRow.append(item);
  });
  dialog.insertBefore(stepsRow,body);
  body.append(el('h2',[d.app?'Application details':'Describe your application','Connect your service','Choose protections','Plan delivery','Review and verify',complete?'Simulation complete':'Review the simulation'][step]));
  if(step>0)foot.append(button('Back',()=>go(step-1)));
  foot.append(button('Start over',()=>begin()));
  [application,connectivity,security,delivery,review,approve][step]();
  if(view==='Expert'&&step>=2&&step<=3){
   try{
    const plan=applicationPlan({...d,strategy:'Offline simulation',useGit:false});
    details(body,'Preview service TMSH',plan.batch);
   }catch{body.append(note('Complete the service fields to preview TMSH.'))}
  }
  if(step<4)foot.append(button('Continue to '+steps[step+1].toLowerCase(),()=>{applicationPlan(d,step);go(step+1)},'primary'));
 }
 function draw(){
  const top=box('appTop'),title=element('strong',screen==='editor'?(d.app?'Modify application':'Publish an application'):
   screen==='compare'?'Compare configurations':screen==='inventory'?'Application inventory':'Deployment status');
  title.id='applicationTitle';top.append(title);
  if(screen==='editor'){
   const tabs=box('appViews');
   for(const v of views){
    const choice=button(v,()=>{view=v;draw()});choice.setAttribute('aria-pressed',String(view===v));tabs.append(choice);
   }
   top.append(tabs);
  }
  top.append(button('Back to Studio',leave));
  body=box('appBody');foot=box('appFoot');alert=note('','appError');alert.setAttribute('role','alert');alert.tabIndex=-1;alert.hidden=true;
  body.append(alert);dialog.replaceChildren(top,body,foot);
  if(screen==='editor')editor();
  else if(screen==='status'){
   if(livePlans())planActions(body,api,null,()=>dialog.open&&screen==='status'&&livePlans());
   else body.append(note('Sign in to the connected administrator session to inspect deployments and rollback receipts.'));
  }else importScreen();
  if(screen!=='editor')foot.append(button(d?'Resume application':'Publish an application',resume,'primary'));
  dialog.scrollTop=0;body.scrollTop=0;
 }
 $('startApp').onclick=resume;
 $('newService').onclick=$('importApp').onclick=()=>show('inventory');
 const links=$('appLinks');
 links.append(button('Compare configurations',()=>show('compare')),button('Protect an application',()=>$('chooseNew').click()),
  button(offlineEdition?'Review application':'Review and deploy',reviewDraft));
 if(!offlineEdition)links.append(button('Deployment status',()=>show('status')));
 window.addEventListener('beforeunload',e=>{if(d&&!complete){e.preventDefault();e.returnValue=true}});
 return {clear};
}
