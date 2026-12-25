// The picker reads fixed declarations. The trace renderer only receives
// parsed settings from the independently bound offline request.
import {modeledBaseline} from './merge-generator.mjs';
import {httpoptionsExamples} from './rc91-httpoptions-examples.mjs';
import {httpchainsExamples} from './rc91-httpchains-examples.mjs';
import {httpproxyExamples} from './rc91-httpproxy-examples.mjs';
import {httpmoreExamples} from './rc91-httpmore-examples.mjs';

const rows=[...httpoptionsExamples(),...httpchainsExamples(),...httpproxyExamples()];
const groups={http:'HTTP',https:'HTTPS with client SSL',waf:'HTTPS with WAF',access:'HTTPS with APM',combined:'HTTPS with WAF and APM'};
const keyOf=row=>row.id.slice(row.group.length+1+(row.mode?row.mode.length+1:0));
const hasResolverOption=row=>keyOf(row).includes('explicit-');
const profiles=['asm,ltm','apm,ltm'];
const byId=new Map(rows.map(row=>[row.id,row]));
const byText=new Map(rows.map(row=>[row.text,row]));
const el=(tag,text='')=>Object.assign(document.createElement(tag),{textContent:text});

export function httpOptionsDraft(id,profile){
 const row=byId.get(id);
 if(!row||!profiles.includes(profile))throw Error('Choose an HTTP example and a modeled profile.');
 const request=Object.freeze({source:'192.0.2.17',destination:'198.51.100.99',port:row.group==='http'?80:443,
  protocol:'tcp',hostname:'shop.example.invalid',uri:'/shop'});
 return Object.freeze({...row,profile,base:modeledBaseline(profile),request,deploymentEnabled:false});
}
export function httpOptionsForInputs(base,text,profile){
 const row=byText.get(text);
 return row&&profiles.includes(profile)&&base===modeledBaseline(profile)?httpOptionsDraft(row.id,profile):null;
}

// Never switch a protected service or its persistence settings to obtain a
// simpler example. serviceComparison checks both exact records independently.
export function httpOptionsPair(text){
 if(typeof text==='string'&&text.includes('ltm virtual /Common/stick91_shop_service ')){
  const samples=httpmoreExamples();
  const source=samples.find(row=>row.text===text);
  if(!source?.fix)return null;
  const corrected=samples.find(row=>row.id===source.fix&&row.group===source.group);
  const advice={
   'request-unchunk':'Compare sustain for request body framing. Review support for chunked requests with the backend.',
   'response-selective':'Compare rechunk for responses. Confirm the framing expected by clients.',
   badmode:'Compare matching for redirect rewriting. Check the public scheme and URL.',
   badinsert:'The alternative disables forwarded address insertion. Confirm which headers the backend needs.',
   both:'Keep the custom HTTP attachment and remove the extra built-in HTTP attachment.'
  }[source.key];
  return corrected&&advice?[advice,corrected.text]:null;
 }
 const row=byText.get(text);
 if(!row)return null;
 const key=keyOf(row);
 if(/^(?:proxy-type-)?explicit(?:-absent|-unused)?$/.test(key)){
  const target=row.id.replace(/-(?:absent|unused)$/,'')+'-linked';
  const change=key.endsWith('-unused')?'Attach the declared resolver to the explicit proxy.':
   key.endsWith('-absent')?'Declare the missing resolver used by the explicit proxy.':
   'Keep explicit proxying and attach a DNS resolver.';
  return [change+' This example uses an empty resolver. Confirm name resolution, proxy routing and access controls separately. Removing the example offline cannot prove proxy traffic will work.',byId.get(target).text];
 }
 if(key==='transparent'&&row.mode){
  return ['The alternative switches transparent to reverse proxying while keeping the security and persistence attachments. Review the intended proxy behavior.',
   byId.get(row.group+'-'+row.mode+'-configured').text];
 }
 const replacements={
  missing:['insert-xforwarded-for-enabled','Use the built-in HTTP parent. Check for any overrides expected from the missing parent.'],
  wrong:['insert-xforwarded-for-enabled','Use /Common/http as the HTTP parent. Keep TCP on the virtual server.'],
  absent:['insert-xforwarded-for-enabled','Attach the HTTP profile declared in this example to the virtual server.'],
  both:['insert-xforwarded-for-enabled','Keep only the custom HTTP attachment. It still inherits /Common/http.'],
  repeat:['insert-xforwarded-for-disabled','Keep a single insertion setting. This example disables insertion. Confirm whether the application needs the forwarded address.'],
  'side-clientside':['side-all','Attach the custom HTTP profile on both sides. Confirm the server-side requirements.'],
  'side-serverside':['side-all','Attach the custom HTTP profile on both sides. Confirm the client-side requirements.'],
  'insert-xforwarded-for-invalid':['insert-xforwarded-for-disabled','Choose enabled or disabled. This example disables insertion. Check the expected upstream header.'],
  'accept-xff-invalid':['accept-xff-disabled','Set acceptance to disabled here. Review the trusted proxy path before considering enabled.'],
  'oneconnect-transformations-invalid':['oneconnect-transformations-disabled','Use a single enabled or disabled value. Check reuse requirements before disabling transformations.'],
  'redirect-rewrite-invalid':['redirect-rewrite-none','Compare with redirect rewriting set to none. Check the URL and scheme returned by the backend.'],
  'proxy-type-invalid':['proxy-type-reverse','Compare the reverse proxy mode used by this service. Confirm the intended proxy behavior.']
 };
 let replacement=replacements[key];
 const chunk=key.match(/^(request|response)-chunking-(invalid|preserve|selective|unchunk)$/);
 if(chunk&&!(chunk[1]==='response'&&chunk[2]==='unchunk')){
  replacement=[chunk[1]+'-chunking-rechunk','Compare rechunk for '+chunk[1]+' chunking. Review framing requirements with both peers before changing this setting.'];
 }
 if(!replacement)return null;
 let [target,advice]=replacement;
 if(row.mode&&!['missing','wrong'].includes(key)){
  target='default';
  advice='Remove the '+key.split('-').slice(0,2).join('-')+' override and review its inherited value on /Common/http. Keep the existing policies and persistence settings.';
 }
 const other=byId.get(row.id.slice(0,-key.length)+target);
 return other&&other.text!==text?[advice,other.text]:null;
}

const fields={
 insert_xforwarded_for:'Insert X-Forwarded-For',
 accept_xff:'Accept X-Forwarded-For',
 oneconnect_transformations:'OneConnect transformations',
 proxy_type:'Proxy type',
 redirect_rewrite:'Redirect rewriting',
 request_chunking:'Request chunking',
 response_chunking:'Response chunking'
};
const flagKeys=['insert_xforwarded_for','accept_xff','oneconnect_transformations'];
const literalKeys={
 proxy_type:['reverse'],
 redirect_rewrite:['all','matching','nodes','none'],
 request_chunking:['rechunk','sustain'],
 response_chunking:['rechunk','sustain','unchunk']
};
const keys=['status','profile','reason','client_ssl','traffic_verified','native_verified','headers_verified',...Object.keys(fields)];

export function checkedHttpOptions(trace){
 const c=trace?.http_options;
 if(c===undefined)return null;
 if(!c||c.traffic_verified!==false||c.native_verified!==false||c.headers_verified!==false||
    Object.keys(c).some(key=>!keys.includes(key))||
    typeof c.reason!=='string'||!c.reason||c.reason.length>1024)throw Error();
 if(c.status==='UNRESOLVED'){
  if(['profile','client_ssl',...Object.keys(fields)].some(key=>c[key]!==null))throw Error();
  return c;
 }
 const access=trace.access?.profile;
 const stock=['/Common/tcp','/Common/clientssl','/Common/oneconnect','/Common/websecurity'];
 if(c.status!=='CONFIGURED'||typeof c.profile!=='string'||c.profile.length>=512||
    !/^\/(?:[a-z0-9_.:%-]+\/)+[a-z0-9_.:%-]+$/i.test(c.profile)||
    c.profile.split('/').some(part=>part==='.'||part==='..')||
    !Array.isArray(trace.profiles)||!trace.profiles.includes('/Common/tcp')||!trace.profiles.includes(c.profile)||
    new Set(trace.profiles).size!==trace.profiles.length||
    [...stock,'/Common/http',access].includes(c.profile)||
    trace.profiles.some(name=>typeof name!=='string'||![c.profile,...stock,access].includes(name))||
    ((trace.profiles.includes('/Common/websecurity')||access)&&(!c.client_ssl||trace.profiles.includes('/Common/oneconnect')))||
    c.client_ssl!==trace.profiles.includes('/Common/clientssl')||Object.keys(fields).every(key=>c[key]===null)||
    flagKeys.some(key=>c[key]!==null&&typeof c[key]!=='boolean')||
    Object.entries(literalKeys).some(([key,allowed])=>c[key]!==null&&!allowed.includes(c[key])))throw Error();
 return c;
}

function displaySettings(target,entries){
 const list=el('ul');
 list.className='flowRules';
 for(const [label,value] of entries)list.append(el('li',label+' · '+value));
 if(entries.length)target.append(list);
 else target.append(el('p','No explicit settings shown. Check inherited values.'));
}

export function httpOptionsPanel(trace,title='HTTP profile settings'){
 const c=checkedHttpOptions(trace);
 if(!c)return null;
 const card=el('details');
 card.className='flowHttpOptions';card.open=true;
 card.append(el('summary',title));
 if(c.status==='UNRESOLVED'){
  card.append(el('p','HTTP settings unresolved'),el('p',c.reason));
 }else{
  card.append(el('strong',c.profile),el('p',c.client_ssl?'Client SSL attached · TLS termination assumed':'No client SSL attached'));
  displaySettings(card,Object.entries(fields).filter(([key])=>c[key]!==null)
    .map(([key,title])=>[title,typeof c[key]==='boolean'?(c[key]?'enabled':'disabled'):c[key]]));
  if(c.accept_xff)card.append(el('p','Check which proxies can supply X-Forwarded-For before trusting a client address.'));
  if(c.oneconnect_transformations)card.append(el('p','This setting alone cannot establish connection reuse.'));
  if(trace.access||trace.waf)card.append(el('p','The profile settings do not establish authentication or WAF enforcement.'));
 }
 card.append(el('p','Only explicit configuration is shown. No headers, redirects, body framing or traffic were verified.'));
 return card;
}

const hints={
 default:'This profile inherits its settings. No explicit overrides are available to trace.',
 repeat:'Two insertion settings conflict. Choose a single value before relying on this profile.',
 explicit:'This explicit proxy configuration omits its DNS resolver. Compare it with the linked resolver example.',
 'proxy-type-explicit':'This explicit proxy configuration omits its DNS resolver. Compare it with the linked resolver example.',
 transparent:'Transparent proxy settings require review. The trace cannot determine HTTP processing in this mode.',
 'proxy-type-transparent':'Review transparent proxy handling separately. No HTTP behavior is inferred for this mode.',
 missing:'The parent is absent from this proposal. Check whether it exists in the baseline.',
 wrong:'Check the parent type. A TCP profile and an HTTP profile serve different purposes.',
 unattached:'The listener still uses the built-in HTTP profile. The custom settings are detached.',
 absent:'The attached name differs from the profile defined here. Check both references.',
 both:'Both HTTP profiles are attached. Check which one should apply.',
 'no-parent':'No parent is declared. Review inheritance before relying on any setting.',
 'no-tcp':'This service omits the explicit TCP profile used by the example.',
 'side-clientside':'This attachment specifies only the client side. Check the server context separately.',
 'side-serverside':'This attachment specifies only the server side. Check the client context separately.',
 reuse:'Check the attached OneConnect profile separately from the HTTP transformation setting.'
};
function settingsPreview(draft){
 const panel=el('div'),line=draft.text.split('\n').find(s=>s.startsWith('ltm profile http '));
 const values=[];
 for(const [,name,value] of line.matchAll(/ (insert-xforwarded-for|accept-xff|oneconnect-transformations|proxy-type|redirect-rewrite|request-chunking|response-chunking) (\S+)/g)){
  values.push([fields[name.replaceAll('-','_')],value]);
 }
 panel.append(el('strong',draft.request.destination+':'+draft.request.port+(draft.group==='http'?' · clear HTTP':' · client SSL')));
 if(draft.mode){
  const layers=draft.group==='waf'?'WAF':draft.group==='access'?'APM':'WAF and APM';
  panel.append(el('p',layers+(draft.mode==='cookie'?' with cookie persistence':' without persistence')+
   '. Policy enforcement, authentication and session affinity require separate checks.'));
 }
 displaySettings(panel,values);
 const key=keyOf(draft);
 if(hasResolverOption(draft)){
  const warning={
   linked:'An empty DNS resolver is attached. Check DNS resolution, routing and proxy access controls. Remove the HTTP profile before removing a newly created resolver. Keep shared resolvers in place.',
   absent:'The profile references a DNS resolver missing from this declaration. Check the inventory.',
   unused:'An empty DNS resolver is declared but the profile has no reference to it.'
  };
  panel.append(el('p',warning[draft.key]));
  return panel;
 }
 const context=key==='transparent'&&draft.mode?
  'Check transparent proxy compatibility with the attached security profiles. A standalone HTTP comparison cannot establish that the combination works.':hints[key]??(
   key.includes('chunking')?'Request and response body framing are separate settings. Check each direction against its peer.':
   key.includes('redirect')?'This setting concerns redirects from the server. Confirm the intended public URL and scheme.':
   key.includes('oneconnect')?'A transformation setting alone cannot establish connection reuse.':
   line.includes('proxy-type')?'Check the intended proxy mode, public redirect URL and both directions of body framing.':
   'Inserting a forwarded address and accepting one are independent. Check the trusted proxy path before enabling acceptance.');
 panel.append(el('p',context));
 return panel;
}
function section(row){
 const key=keyOf(row);
 if(hasResolverOption(row))return key.startsWith('proxy-type-')?'Resolver · proxy type only':'Resolver · full profile';
 if(['default','configured','explicit','transparent','reuse'].includes(key))return 'Profile examples';
 if(/^(insert-|accept-|off|forward|repeat)/.test(key))return 'Forwarded addresses';
 if(/^(oneconnect|proxy|redirect)/.test(key))return 'Proxy, reuse and redirects';
 if(key.includes('chunking'))return 'Request and response framing';
 return 'Profile dependencies';
}

function optionLabel(row){
 const key=keyOf(row);
 if(hasResolverOption(row)){
  const prefix=row.mode?'':key.startsWith('proxy-type-')?'Type · ':'Full · ';
  return prefix+({linked:'Link resolver',absent:'Missing resolver',unused:'Unused resolver'})[row.key];
 }
 const short={
  default:'Inherit HTTP settings',configured:'Reverse proxy settings',explicit:'Explicit proxy settings',
  transparent:'Transparent proxy',reuse:'Attach OneConnect',forward:'Insert and accept XFF',
  off:'Disable both XFF settings',repeat:'Conflicting XFF values',both:'Two HTTP profiles',
  wrong:'TCP parent',unattached:'Profile detached',absent:'Missing profile'
 };
 if(short[key])return short[key];
 for(const [field,name] of Object.entries({
  'insert-xforwarded-for':'Insert XFF','accept-xff':'Accept XFF','oneconnect-transformations':'Transform',
  'proxy-type':'Proxy','redirect-rewrite':'Redirect','request-chunking':'Request','response-chunking':'Response'
 }))if(key.startsWith(field+'-'))return name+' · '+key.slice(field.length+1);
 return row.label;
}

export function mountHttpOptionsBuilder(root,{pending,apply}){
 const settings=el('div'),preview=el('details'),code=el('pre'),guide=el('div');
 settings.className='stackSettings';
 function field(name,title){
  const label=el('label',title),select=el('select');
  select.id='vHttpOptions'+name;
  label.append(select);settings.append(label);
  return select;
 }
 const profile=field('Profile','Modeled profile'),service=field('Group','Client connection');
 const mode=field('Mode','Persistence'),choice=field('Case','HTTP settings');
 for(const modules of profiles)profile.add(new Option(modules.toUpperCase().replace(',',' + '),modules));
 for(const [value,title] of Object.entries(groups))service.add(new Option(title,value));
 mode.add(new Option('None','plain'));mode.add(new Option('Built-in cookie','cookie'));
 guide.id='vHttpOptionsMap';guide.setAttribute('role','status');
 code.id='vHttpOptionsPreview';preview.append(el('summary','Preview HTTP declaration'),code);
 const button=el('button','Verify HTTP settings offline'),error=el('p');
 button.id='vHttpOptionsGenerate';button.type='button';error.setAttribute('role','alert');
 root.replaceChildren(el('p','Compare a custom profile on the same two-member service. Some examples contain deliberate errors.'),
  settings,guide,preview,el('p','After checking, open Trace a request offline to inspect the attached profile. No HTTP request is sent.'),button,error);
 const current=()=>httpOptionsDraft(choice.value,profile.value);
 function render(){
  const draft=current();
  guide.replaceChildren(settingsPreview(draft));
  code.textContent=draft.text;error.textContent='';
 }
 function populate(){
  const key=choice.value?keyOf(byId.get(choice.value)):'configured';
  const basic=['http','https'].includes(service.value);
  mode.parentElement.hidden=basic;
  mode.disabled=basic;
  const matching=rows.filter(row=>row.group===service.value&&(basic||row.mode===mode.value));
  const sections=new Map();
  for(const row of matching){
   const title=section(row);
   if(!sections.has(title))sections.set(title,Object.assign(el('optgroup'),{label:title}));
   sections.get(title).append(Object.assign(new Option(optionLabel(row),row.id),{title:row.label}));
  }
  choice.replaceChildren(...sections.values());
  choice.value=(matching.find(row=>keyOf(row)===key)??matching.find(row=>keyOf(row)==='configured')).id;
  render();
 }
 service.onchange=mode.onchange=()=>{pending();populate()};
 profile.onchange=choice.onchange=()=>{pending();render()};
 button.onclick=async()=>{
  if(button.disabled)return;
  const draft=current();
  button.disabled=true;
  try{await apply(draft.profile,draft.base,draft.text)}
  catch{error.textContent='Unable to check this HTTP profile. Review the draft and retry.'}
  finally{button.disabled=false}
 };
 populate();
}
