// The preview describes fixed declarations. It cannot infer an HTTP session
// or choose TLS profiles from an imported configuration.
import {h2Examples,h2Pair} from './rc91-h2-examples.mjs';
import {h2routerExamples,h2routerPair} from './rc91-h2router-examples.mjs';
import {modeledBaseline} from './merge-generator.mjs';

const profiles=['asm,ltm','apm,ltm'];
const services={terminating:'Client only',bridge:'Client and server',origin:'Server only',clear:'Neither side'};
const rows=[...h2Examples(),...h2routerExamples()];
const byId=new Map(rows.map(row=>[row.id,row]));
const byText=new Map(rows.map(row=>[row.text,row]));
const el=(tag,text='')=>Object.assign(document.createElement(tag),{textContent:text});
const request=Object.freeze({source:'192.0.2.8',destination:'198.51.100.185',port:443,hostname:'shop.example.invalid',uri:'/'});
const sections={
 standard:'HTTP and HTTP/2 contexts',reuse:'OneConnect',mrf:'Message routing syntax checks',
 sni:'SNI, transport and security',parent:'Client TLS renegotiation',
 routerstandard:'HTTP message routing profile',routerfront:'Router contexts',
 routercustom:'Custom HTTP profiles',routerplain:'Router comparisons'
};
const guidance={
 http:'The listener keeps HTTP processing without an HTTP/2 profile. Compare the client protocol requirements.',
 nohttp:'Compare adding an HTTP profile alongside HTTP/2. Check the context of each attachment.',
 gateway:'HTTP/2 is on the client side and HTTP is on the server side. Check the client-side HTTP dependency.',
 front:'Only the client has an explicit HTTP context. Review backend HTTP processing separately.',
 implicit:'The HTTP/2 attachment has no explicit context. Compare an explicit client-side attachment.',
 both:'Compare HTTP/2 on both connections with client HTTP/2 only. Check backend protocol support separately.',
 server:'Compare client HTTP/2 or HTTP/2 on both sides instead of the server alone.',
 back:'The server has HTTP/2 without an HTTP profile. Compare HTTP and HTTP/2 on both connections.',
 plain:'Compare an HTTP profile on both connections before testing HTTP/2 on both sides.',
 reuse:'Check whether connection reuse is compatible with the HTTP/2 context and backend requests.',
 reusefront:'OneConnect is scoped only to the client. Compare OneConnect with no explicit context.',
 reuseback:'OneConnect is scoped only to the server. Compare OneConnect with no explicit context.',
 reuseonly:'OneConnect is attached without HTTP or HTTP/2. Verify how requests should be separated.',
 reusehttp:'Compare HTTP connection reuse with and without HTTP/2.',
 udp:'This configuration changes the transport to UDP. Check the transport requirements for the attached HTTP profiles.',
 fast:'FastL4 replaces the TCP profile here. Check whether the service needs full HTTP processing.',
 security:'Web security processing is attached without a WAF policy in this example. No enforcement decision follows.',
 parent:'The attached client SSL profile gets its renegotiation setting from a custom parent.',
 parentinherit:'No explicit renegotiation setting occurs in the custom chain. Check the effective value.',
 parentenabled:'The parent enables renegotiation. Compare a parent that disables it for client HTTP/2.',
 stock:'The built-in client SSL profile has no settings in this declaration. Compare a custom profile with explicit renegotiation.',
 inherit:'This client profile relies on the built-in parent for renegotiation. Check the effective setting.',
 renegotiate:'Compare disabling TLS renegotiation for a listener with client HTTP/2.',
 stockboth:'Check client renegotiation and server HTTP/2 routing as separate dependencies.',
 stockserver:'Server HTTP/2 is attached independently of the built-in client TLS profile.',
 stockhttp:'The built-in client TLS profile is attached without HTTP/2. Check its effective settings separately.',
 routerstandard:'Compare the HTTP router attachment with a client HTTP/2 listener without the router.',
 routerserver:'Check the server-side HTTP/2 attachment. Compare keeping the router with HTTP/2 on the client only.',
 routerboth:'The router and HTTP/2 overlap on the server. Compare keeping the router with HTTP/2 on the client only, or removing the router.',
 routerhttp:'This isolates the HTTP router profile without HTTP/2 or OneConnect.',
 routerreuse:'Compare removing OneConnect to keep message routing. Removing the router instead changes how requests are routed.',
 routerhttpreuse:'This combines OneConnect with message routing even without HTTP/2. Compare keeping the router without connection reuse.',
 routernohttp:'The HTTP router and HTTP profile are distinct. Check the missing HTTP attachment.',
 routerfront:'The router is scoped to the client. Compare a router on both connections.',
 routerback:'The router is scoped to the server. Compare a router on both connections.',
 routergateway:'The HTTP profile is only on the server. Compare HTTP on both sides with the router attached.',
 routercustom:'The custom HTTP profile inherits from /Common/http. No router is attached.',
 routercustomhttp:'This control isolates the custom HTTP profile without a router or HTTP/2.',
 routercustomboth:'Check the server-side HTTP/2 attachment and the router together. Changing only the HTTP parent does not remove that combination.',
 routerplain:'This is a reference listener with HTTP only. Compare it with the HTTP router profile.',
 routerclient:'The router is omitted. Compare the same service with the router attached.',
 routerssl:'Check the upstream TLS name settings separately from HTTP message routing.'
};
function declarations(text){
 const lines=text.split('\n'),vip=lines.find(line=>line.startsWith('ltm virtual '));
 const body=vip.match(/ profiles \{ (.+?) \} (?:http-mrf-routing|serverssl-use-sni|source-address-translation)/)[1];
 const entries=Array.from(body.matchAll(/(\S+) \{ (?:context (\w+) )?\}/g),
  ([,path,context])=>Object.freeze({path,context}));
 const definitions=lines.filter(line=>line.startsWith('ltm profile ')).map(line=>{
  const [,kind,path,parent,renegotiation]=line.match(/^ltm profile (client-ssl|http) (\S+) \{ defaults-from (\S+)(?: renegotiation (\w+))? \}$/);
  return Object.freeze({kind,path,parent,renegotiation});
 });
 return Object.freeze({entries:Object.freeze(entries),definitions:Object.freeze(definitions),
  transport:vip.match(/ ip-protocol (\w+)/)[1],mrf:vip.match(/ http-mrf-routing (\w+)/)?.[1],
  sni:vip.match(/ serverssl-use-sni (\w+)/)?.[1]});
}
export function h2Draft(id,profile){
 const row=byId.get(id);
 if(!row||!profiles.includes(profile))throw Error('Select an HTTP example and modeled profile.');
 const stack=declarations(row.text);
 return Object.freeze({...row,stack,request,profile,base:modeledBaseline(profile),deploymentEnabled:false});
}
export function h2ForInputs(base,text,profile){
 const row=byText.get(text);
 return row&&profiles.includes(profile)&&base===modeledBaseline(profile)?h2Draft(row.id,profile):null;
}
function candidate(row){
 const pair=row.id.includes('-router')?h2routerPair:h2Pair;
 const other=byText.get(pair(row.text)?.[1]);
 return other&&other.text!==row.text?other:null;
}
function describe(row){
 const panel=el('section'),cards=el('ul'),key=row.id.slice(row.group.length+1);
 const {entries,definitions,transport,mrf,sni}=row.stack;
 panel.className='siteDiagram';
 panel.setAttribute('aria-label','HTTP profile attachments');
 panel.append(el('strong',row.label),el('p','Client → 198.51.100.185:443 → pool → 192.0.2.185:8443'));
 function card(title,lines){
  const li=el('li');
  li.append(el('strong',title),...lines.map(line=>el('span',line)));
  cards.append(li);
 }
 for(const [title,scope] of [['Client only','clientside'],['Server only','serverside'],['Shared and implicit',null]]){
  const names=entries.filter(e=>scope?e.context===scope:!e.context||e.context==='all')
   .map(e=>e.path+(scope?'':e.context?' · both sides':' · implicit context'));
  card(title,names.length?names:['No side-specific profile']);
 }
 const show=value=>value??'not explicit';
 const route=entries.find(e=>e.path==='/Common/httprouter');
 const routing=route?'router profile · '+route.context:mrf?mrf+' (requested only)':'not explicit';
 card('Virtual server',['Transport · '+transport.toUpperCase(),'HTTP message routing · '+routing,
  'Server-side SNI · '+show(sni),'TLS profiles · '+services[row.group]]);
 for(const item of definitions){
  card(item.path,['Parent · '+item.parent,item.kind==='http'?'Custom HTTP profile':'TLS renegotiation · '+show(item.renegotiation)]);
 }
 panel.append(cards);
 if(mrf){
  const issue=el('p','Both lab VEs rejected the http-mrf-routing syntax in these examples. Check /Common/httprouter as a profile attachment separately.');
  issue.className='siteWarning';panel.append(issue);
 }
 if(entries.some(e=>e.path==='/Common/http2')&&!entries.some(e=>e.context==='clientside'&&(e.path.endsWith('_client')||e.path==='/Common/clientssl'))){
  panel.append(el('p','HTTP/2 has no client TLS profile here. Compare HTTP only, or add a client SSL profile with renegotiation disabled.'));
 }
 const tls=entries.some(e=>e.path==='/Common/serverssl');
 const advice=key==='sni'?(tls?'Check the server SSL profile and the intended upstream server name.':
  'Server-side SNI is enabled without a server SSL profile. Check the intended backend TLS setup.'):guidance[key];
 if(advice)panel.append(el('p',advice));
 const guide=el('details');
 guide.append(el('summary','How these settings interact'),
  el('p','The HTTP/2 context identifies which connection uses the profile. The HTTP router profile configures message routing (MRF) separately from the HTTP profile.'),
  el('p','OneConnect controls connection reuse. Check it alongside HTTP processing and the backend protocol.'),
  el('p','A client SSL profile can inherit renegotiation from a parent. Server SSL handles the other connection. Port numbers alone cannot establish TLS.'));
 panel.append(guide,el('p','These are configured settings. No protocol negotiation, connection reuse or traffic was tested.'));
 return panel;
}

export function h2Review(row){
 const review=el('details');
 review.id='vH2Review';review.open=true;
 review.append(el('summary','Proposed HTTP connections'),describe(row));
 return review;
}

export function mountH2Builder(root,{pending,apply}){
 const settings=el('div');
 settings.className='stackSettings';
 function field(key,title){
  const label=el('label',title),select=el('select');
  select.id='vH2'+key;
  label.append(select);settings.append(label);
  return select;
 }
 const profile=field('Profile','Modeled profile'),group=field('Group','TLS connections'),choice=field('Case','HTTP configuration');
 for(const key of profiles)profile.add(new Option(key.toUpperCase().replace(',',' + '),key));
 for(const [key,title] of Object.entries(services))group.add(new Option(title,key));
 const map=el('div'),preview=el('details'),code=el('pre'),note=el('p'),error=el('p');
 map.id='vH2Map';code.id='vH2Preview';
 note.setAttribute('role','status');error.setAttribute('role','alert');
 preview.append(el('summary','Preview configuration'),code);
 const check=el('button','Verify profiles offline'),reset=el('button','Preview alternative');
 check.id='vH2Generate';reset.id='vH2Alternative';
 check.type=reset.type='button';
 root.replaceChildren(el('p','Compare the connection from a client to BIG-IP with the connection to the backend. Switch TLS settings to see how the same HTTP options interact. Some examples contain deliberate errors.'),
  settings,note,map,preview,check,reset,error);
 const current=()=>h2Draft(choice.value,profile.value);
 function render(){
  const row=current();
  code.textContent=row.text;
  map.replaceChildren(describe(row));
  reset.hidden=!candidate(row);
  error.textContent=note.textContent='';
 }
 function populate(key='standard'){
  choice.replaceChildren();
  let section;
  for(const row of rows.filter(item=>item.group===group.value)){
   const title=sections[row.id.slice(row.group.length+1)];
   if(title){
    section=el('optgroup');
    section.label=title;choice.append(section);
   }
   section.append(new Option(row.label,row.id));
  }
  const next=group.value+'-'+key;
  choice.value=byId.has(next)?next:group.value+'-standard';
  render();
  if(next!==choice.value)note.textContent='This option is unavailable for these connections. The standard settings are shown.';
 }
 group.onchange=()=>{
  pending();
  const row=byId.get(choice.value);
  populate(row.id.slice(row.group.length+1));
 };
 choice.onchange=profile.onchange=()=>{pending();render()};
 reset.onclick=()=>{
  const target=candidate(current());
  if(!target)return;
  pending();
  group.value=target.group;
  populate(target.id.slice(target.group.length+1));
  note.textContent='Only the preview changed to “'+services[target.group]+' · '+target.label+'”. Verify this example separately to replace the editor contents.';
 };
 check.onclick=async()=>{
  if(check.disabled)return;
  const row=current();
  check.disabled=true;
  try{await apply(row.profile,row.base,row.text)}
  catch{error.textContent='Unable to check these HTTP settings. Review the draft and retry.'}
  finally{check.disabled=false}
 };
 populate();
}
