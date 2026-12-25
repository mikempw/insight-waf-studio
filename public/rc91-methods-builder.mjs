// Only exact, local lab declarations can supply the optional method or an
// alternative. The merge verifier checks each result against both VE records.
import {methodsExamples} from './rc91-methods-examples.mjs';
import {methodguardExamples} from './rc91-methodguard-examples.mjs';
import {modeledBaseline} from './merge-generator.mjs';

const profiles=['asm,ltm','apm,ltm'];
const services={http:'HTTP',https:'HTTPS',waf:'HTTP with WAF',secure:'HTTPS with WAF'};
const labels={
 post:'POST',get:'GET',several:'POST, PUT or PATCH',except:'Exclude GET and HEAD',
 host:'POST and hostname',path:'POST and URI path',both:'POST, hostname and path',
 fallback:'Explicit fallback',first:'Fallback first',
 implicit:'Omit equals',request:'Explicit request event',bare:'Omit all',
 lower:'Lowercase post',sensitive:'Case-sensitive post',insensitive:'Case-insensitive post',
 custom:'Custom method QATEST',proxy:'Proxy request event',response:'Response event',
 empty:'Empty method set','missing-values':'Omit values','wrong-field':'Path field on a method',
 'bad-operator':'Unknown operator','no-http':'Missing HTTP profile','missing-pool':'Missing shop pool'
};
const picker=[
 ['Methods and conditions',['post','get','several','except','host','path','both','fallback','first']],
 ['Spelling and events',['implicit','request','bare','lower','sensitive','insensitive','custom','proxy','response']],
 ['Missing or invalid settings',['empty','missing-values','wrong-field','bad-operator','no-http','missing-pool']]
];
const el=(tag,text='')=>Object.assign(document.createElement(tag),{textContent:text});
const rows=[...methodsExamples(),...methodguardExamples()].map(({id,text})=>{
 const [group,...tail]=id.split('-');
 const fallback=['guard','disable'].includes(tail[0])?tail.shift():'plain',key=tail.join('-');
 const tls=group==='https'||group==='secure',waf=group==='waf'||group==='secure';
 const condition=text.match(/conditions \{ 0 \{ (http-method [^{}]+(?:\{ [^}]*\})?) \}/)?.[1];
 if(!condition||!labels[key]||!services[group])throw Error('Incomplete HTTP example '+id);
 const request=Object.freeze({source:'192.0.2.25',destination:'198.51.100.99',port:tls?443:80,protocol:'tcp',
  hostname:'shop.example.invalid',uri:'/shop/cart',method:key==='get'?'GET':key==='custom'?'QATEST':'POST'});
 return Object.freeze({id,group,key,fallback,label:labels[key],text,waf,tls,condition,request});
});
const byText=new Map(rows.map(row=>[row.text,row]));
const byId=new Map(rows.map(row=>[row.id,row]));

export function methodsForInputs(base,text,profile){
 const row=byText.get(text);
 if(!row||!profiles.includes(profile)||base!==modeledBaseline(profile))return null;
 return Object.freeze({...row,base,profile});
}
const fixes={
 proxy:'Use the request event for this listener. Confirm that inspecting the client request is intended.',
 response:'Move the comparison to the request event so the method can drive forwarding.',
 empty:'Supply the intended method. This example selects POST only.',
 'missing-values':'Supply a nonempty values block. Check that POST is intended.',
 'wrong-field':'Compare the whole HTTP method. Use a separate URI condition for a path.',
 'bad-operator':'Replace the invalid operator with equals to match POST.',
 'no-http':'Attach the HTTP profile so the policy can inspect requests.',
 'missing-pool':'Reference the declared shop pool. Confirm the intended backend before redirecting requests.'
};
export function methodsPair(text){
 const row=byText.get(text);
 if(!row)return null;
 const advice=fixes[row.key],needsFallback=row.waf&&row.fallback==='plain';
 if(!advice&&!needsFallback)return null;
 const key=advice||row.key==='fallback'?'post':row.key;
 const alternate=byId.get(row.group+'-'+(row.waf?'guard-':'')+key);
 if(!alternate||alternate===row)return null;
 const extra=needsFallback?'Enable the same WAF policy on the unconditional fallback to the main pool. Confirm inspection is intended for these requests.':'';
 return [[advice,extra].filter(Boolean).join(' '),alternate.text];
}

function guide(row){
 const {key}=row;
 return ({
  several:'Compare POST, PATCH and GET on the same path.',
  except:'Compare HEAD and POST. Review the scope of every other method.',
  host:'Keep POST and change the HTTP hostname to other.example.invalid.',
  path:'Keep POST and change the path to /other.',
  both:'Change the method, hostname or path one at a time. Check all three conditions.',
  first:'The unconditional rule has ordinal 0 and precedes the method check.',
  fallback:'Compare the conditional rule and the explicit otherwise rule.',
  lower:'The value is lowercase. Confirm the comparison semantics before relying on it.',
  sensitive:'The value is lowercase and explicitly case-sensitive. Compare it with POST.',
  insensitive:'The value is lowercase and explicitly case-insensitive. Compare it with POST.',
  custom:'Compare QATEST and POST. A method match cannot establish WAF acceptance or application support.',
  proxy:'A proxy request is a different event. Confirm the intended inspection point.',
  response:'Request and response events have different timing. Check when the method is available.',
  'no-http':'Check the HTTP profile required by this policy.',
  'missing-pool':'The store rule references an undeclared pool.'
 })[key]??'Compare POST and GET, then leave the method unspecified to see where the model needs more information.';
}

function diagram(row){
 const section=el('section'),branches=el('ul');
 section.className='siteDiagram';
 const {request:q,key}=row;
 section.append(el('strong',q.method+' '+q.hostname+q.uri+' · '+services[row.group]+' on '+q.port),
  el('p',row.condition));
 function card(title,target,note){
  const entry=el('li');
  entry.append(el('strong',title),el('b',target),el('span',note));
  return entry;
 }
 const store=card('Store rule',key==='missing-pool'?'/Common/method91_absent':'/Common/method91_shop',
  row.waf?'ASM action · enable /Common/method91_guard':'Forwarding action');
 const fallback=card(row.fallback!=='plain'||['first','fallback'].includes(key)?'Otherwise rule':'Listener default',
  '/Common/method91_main',row.fallback==='guard'?'ASM action · enable /Common/method91_guard':
   row.fallback==='disable'?'ASM action · disable':row.waf?'No explicit ASM fallback action':'Check which action applies when the method differs.');
 if(key==='first')branches.append(fallback,store);
 else branches.append(store,fallback);
 section.append(branches,el('p',guide(row)));
 if(row.fallback==='disable'){
  const warning=el('p','The fallback explicitly disables WAF inspection. Compare only where that exception is intended.');
  warning.className='siteWarning';section.append(warning);
 }
 return section;
}
export function methodsReview(row){
 const panel=diagram(row);
 panel.append(el('p',(row.tls?'No TLS handshake was tested. ':'')+
  (row.waf?'Check ASM provisioning. Policy selection cannot prove WAF enforcement or an HTTP allow or block decision. ':
   'The configured pool does not establish delivery. ')+'No HTTP requests were sent.'));
 return panel;
}

export function mountMethodsBuilder(root,{pending,apply}){
 const settings=el('div'),preview=el('details'),summary=el('div'),code=el('pre'),error=el('p');
 settings.className='stackSettings';
 function field(id,title){
  const label=el('label',title),input=el('select');
  input.id='vMethods'+id;label.append(input);settings.append(label);
  return input;
 }
 const profile=field('Profile','Modeled profile'),group=field('Group','Service');
 const fallback=field('Fallback','WAF fallback action'),choice=field('Case','Policy condition');
 for(const key of profiles)profile.add(new Option(key.toUpperCase().replace(',',' + '),key));
 for(const [key,title] of Object.entries(services))group.add(new Option(title,key));
 fallback.add(new Option('Enable the same policy','guard'));
 fallback.add(new Option('Omit the WAF action','plain'));
 fallback.add(new Option('Disable WAF inspection','disable'));
 const button=el('button','Generate and verify offline');
 button.type='button';button.id='vMethodsGenerate';
 summary.id='vMethodsMap';summary.setAttribute('role','status');
 code.id='vMethodsPreview';error.setAttribute('role','alert');
 preview.append(el('summary','Preview pools, policy and listener'),code);
 root.replaceChildren(el('p','Choose the service and condition. After verification, use Trace a request offline to compare HTTP methods without sending traffic.'),
  settings,summary,preview,button,error);
 function render(){
  const row=byId.get(choice.value);
  summary.replaceChildren(diagram(row));
  code.textContent=row.text;error.textContent='';
 }
 function populate(key='post'){
  const requireWaf=['waf','secure'].includes(group.value);
  fallback.parentElement.hidden=!requireWaf;
  const mode=requireWaf?fallback.value:'plain';
  const prefix=group.value+'-'+(mode==='plain'?'':mode+'-');
  choice.replaceChildren();
  for(const [title,keys] of picker){
   const category=el('optgroup');category.label=title;
   for(const k of keys)if(byId.has(prefix+k))category.append(new Option(labels[k],prefix+k));
   if(category.children.length)choice.append(category);
  }
  const sameCondition=byId.has(prefix+key);
  choice.value=prefix+(sameCondition?key:'post');
  render();
  if(!sameCondition)summary.prepend(el('p','The previous condition is unavailable for this service and fallback. Previewing POST.'));
 }
 group.onchange=fallback.onchange=()=>{pending();populate(byId.get(choice.value).key)};
 choice.onchange=profile.onchange=()=>{pending();render()};
 button.onclick=async()=>{
  if(button.disabled)return;
  const row=byId.get(choice.value);
  button.disabled=true;
  try{await apply(profile.value,modeledBaseline(profile.value),row.text)}
  catch{error.textContent='Unable to verify this example. Reload and try again.'}
  finally{button.disabled=false}
 };
 populate();
}
