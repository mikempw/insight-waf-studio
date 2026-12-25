// Parse only exact, fixed examples. The review diagram describes declarations
// and never infers an effective TLS configuration from a customer's text.
import {sniExamples,sniPair} from './rc91-sni-examples.mjs';
import {tlsstackExamples,tlsfixExamples,tlsstackPair} from './rc91-tlsstack-examples.mjs';
import {modeledBaseline} from './merge-generator.mjs';

const profiles=['asm,ltm','apm,ltm'];
const services={client:'Client connection',server:'Server connection',bridge:'Both connections',
 https:'HTTPS service',waf:'HTTPS + WAF',classic:'APM · Standard logout',access:'APM · Modern logout',
 protected:'APM + WAF · Standard logout',combined:'APM + WAF · Modern logout'};
const sections={
 standard:'Default profile',require:'SNI requirements',same:'Server names',
 stock:'Attachments',inherit:'Inheritance',third:'Profile count and context',forward:'Server-side SNI'
};
const combinedSections={standard:'Profiles and parents',nohttp:'Service dependencies',optional:'SNI and context'};
const stackExamples=[...tlsstackExamples(),...tlsfixExamples()];
const cases=[...sniExamples(),...stackExamples];
const byId=new Map(cases.map(row=>[row.id,row]));
const byText=new Map(cases.map(row=>[row.text,row]));
const el=(tag,text='')=>Object.assign(document.createElement(tag),{textContent:text});
const request=Object.freeze({source:'192.0.2.8',destination:'198.51.100.184',port:443,hostname:'shop.example.invalid',sni:'shop.example.invalid',uri:'/'});
const stackRequest=Object.freeze({...request,destination:'198.51.100.181'});
const guidance={
 implicit:'Check which profile should be the default. Neither declares one explicitly.',
 neither:'Both profiles disable the default. Compare one explicit default on this connection.',
 both:'Two attached profiles declare themselves the default. Compare a single default per connection.',
 require:'Check which profile should require a name. Compare a requirement on the default profile only.',
 mixed:'The first profile requires SNI. Compare that profile with an explicit default.',
 'require-last':'Only the second profile requires SNI. Compare moving that requirement to the default.',
 'require-all':'Both profiles require SNI. Compare keeping this requirement only on the default.',
 same:'The same server name appears twice. Check whether the profiles should serve different names.',
 case:'Do not rely on letter case alone to distinguish hostnames.',
 dot:'Review the trailing dot. Test actual client names and certificate coverage.',
 none:'The second profile declares the literal setting “none”. Check the effective value on the target.',
 wildcard:'The wildcard and exact host may overlap. Test the intended certificate for each name.',
 detached:'The second profile is declared but detached. Check the intended listener attachments.',
 missing:'A referenced TLS profile is missing. Restore it or choose an existing attachment.',
 late:'The listener appears first. Review object order separately if translating this merge into commands.',
 inherit:'Both profiles inherit from the same default. Review the effective default on each connection.',
 override:'Compare the parent setting with the default explicitly disabled on the second profile.',
 shared:'Both profiles inherit the same name. Compare distinct names and a single effective default.',
 all:'Both contexts are explicit. Compare the client and server contexts separately.',
 auto:'Contexts are implicit. Check which side the target uses for each attachment.',
 swapped:'The attachment contexts are reversed. Compare each profile type with its connection.'
};

const stackGuidance={
 collision:'The client and server profiles share a name. Check each attachment with distinct names.',
 parent:'The client profile refers to an absent parent. Compare a client SSL parent.',
 backend:'The server profile refers to an absent parent. Compare a server SSL parent.',
 opposite:'A client profile refers to a server SSL parent. Review both profile types.',
 nohttp:'The listener has no HTTP profile. Check dependencies before adding policies.',
 node:'The node and pool member have different names but the same address. Check for an address conflict.',
 pool:'The listener references a missing pool. The declared pool is not attached.',
 optional:'Check the required name on the second client profile independently of the default.',
 source:'Only clients within 192.0.2.0/24 match this source filter.',
 inherit:guidance.override,duplicate:guidance.same,nochoice:guidance.implicit,two:guidance.both,wrong:guidance.swapped
};

function declarations(text){
 const lines=text.split('\n');
 const listener=lines.find(line=>line.startsWith('ltm virtual '));
 const settings=[];
 for(const line of lines){
  const profile=line.match(/^ltm profile (client|server)-ssl (\S+) \{ defaults-from (\S+)(.*?) \}$/);
  if(!profile)continue;
  const [,side,name,parent,values]=profile;
  settings.push({side,name,parent,serverName:values.match(/ server-name (\S+)/)?.[1],
   isDefault:values.match(/ sni-default (\S+)/)?.[1],require:values.match(/ sni-require (\S+)/)?.[1]});
 }
 const entries=[];
 const attached=new Set();
 for(const [,name,context] of listener.matchAll(/(\/Common\/(?:(?:sni|tls)91_(?:client|server)_\w+|(?:client|server)ssl)) \{ (?:context (\w+) )?\}/g)){
  attached.add(name);
  const stock=/^\/Common\/(?:client|server)ssl$/.test(name);
  const matches=settings.filter(setting=>setting.name===name);
  if(!matches.length)entries.push({name,side:name.includes('client')?'client':'server',context,role:stock?'Built-in':'Missing'});
  for(const setting of matches)entries.push({...setting,context,role:matches.length===1?'Attached':'Ambiguous'});
 }
 for(const p of settings){
  if(!attached.has(p.name))entries.push({...p,role:entries.some(e=>e.parent===p.name)?'Parent':'Detached'});
 }
 return Object.freeze(entries.map(Object.freeze));
}
export function sniDraft(id,profile){
 const row=byId.get(id);
 if(!row||!profiles.includes(profile))throw Error('Select a TLS example and modeled profile.');
 const use=row.text.match(/ serverssl-use-sni (\w+)/)?.[1];
 const service=stackExamples.includes(row);
 return Object.freeze({...row,service,request:service?stackRequest:request,profile,base:modeledBaseline(profile),entries:declarations(row.text),
  use,deploymentEnabled:false});
}
export function sniForInputs(base,text,profile){
 const row=byText.get(text);
 return row&&profiles.includes(profile)&&base===modeledBaseline(profile)?sniDraft(row.id,profile):null;
}
function candidate(row){
 const pair=row.service?tlsstackPair:sniPair;
 const other=byText.get(pair(row.text)?.[1]);
 return other&&other.text!==row.text?other:null;
}
function describe(row){
 const panel=el('section'),cards=el('ul');
 panel.className='siteDiagram';
 panel.setAttribute('aria-label','TLS profile attachments');
 const key=row.id.slice(row.group.length+1);
 const pool=key==='pool'?'Missing pool':row.service?'Pool → 192.0.2.181:8443':'Pool → 192.0.2.184:8443';
 panel.append(el('strong',row.label),el('p','Client → '+row.request.destination+':443 → '+pool));
 const show=value=>value??'not explicit';
 for(const entry of row.entries){
  const item=el('li'),side=entry.side==='client'?'Client':'Server';
  const {name,role,context,parent,serverName,isDefault,require}=entry;
  item.append(el('strong',side+' · '+name.replace('/Common/','')));
  if(role==='Missing'||role==='Ambiguous')item.className='siteWarning';
  item.append(el('span',role+(['Parent','Detached'].includes(role)?'':' · Context '+show(context))));
  if(parent){
   item.append(el('span','Parent · '+parent),el('span','Name · '+show(serverName)),
    el('span','SNI default · '+show(isDefault)),el('span','Require SNI · '+show(require)));
  }
  cards.append(item);
 }
 panel.append(cards,el('p','Server-side SNI selection · '+show(row.use)));
 if(row.group==='client')panel.append(el('p','No server TLS profile is attached. Confirm what the backend expects on port 8443.'));
 if(row.text.includes('apm profile access ')){
  const logout=row.text.includes('source modern type logout')?'Modern':'Standard';
  panel.append(el('p','APM policy · '+logout+' logout · Deny ending only. No authentication was tested.'));
  if(logout==='Modern')panel.append(el('p','Compare the standard logout setup. Check the TLS profiles and HTTP dependencies separately.'));
  if(row.profile==='asm,ltm')panel.append(el('p','APM is absent from the modeled profile.'));
 }
 if(row.text.includes('asm policy ')){
  panel.append(el('p','WAF policy · Blocking mode configured. Enforcement is unverified.'));
  if(row.profile==='apm,ltm')panel.append(el('p','ASM is absent from the modeled profile.'));
 }
 const note=(row.service?stackGuidance:guidance)[key];
 if(note)panel.append(el('p',note));
 panel.append(el('p','Values show explicit settings. Trace a request to compare TLS SNI with the HTTP hostname. Configuration validation cannot prove a TLS handshake, certificate choice or traffic delivery.'));
 return panel;
}

export function sniReview(row){
 const review=el('details');
 review.id='vSniReview';
 review.open=true;
 review.append(el('summary','Configured TLS profiles'),describe(row));
 return review;
}

export function mountSniBuilder(root,{pending,apply}){
 const settings=el('div');
 settings.className='stackSettings';
 function field(key,title){
  const label=el('label',title),select=el('select');
  select.id='vSni'+key;
  label.append(select);settings.append(label);
  return select;
 }
 const profile=field('Profile','Modeled profile'),group=field('Group','Vary TLS profiles on'),choice=field('Case','Profile configuration');
 for(const key of profiles)profile.add(new Option(key.toUpperCase().replace(',',' + '),key));
 for(const [key,title] of Object.entries(services))group.add(new Option(title,key));
 const map=el('div'),preview=el('details'),code=el('pre'),note=el('p'),error=el('p');
 map.id='vSniMap';code.id='vSniPreview';
 note.setAttribute('role','status');error.setAttribute('role','alert');
 preview.append(el('summary','Preview configuration'),code);
 const check=el('button','Verify TLS profiles offline'),reset=el('button','Preview alternative');
 check.id='vSniGenerate';reset.id='vSniAlternative';
 check.type=reset.type='button';
 root.replaceChildren(el('p','Server Name Indication (SNI) carries the requested name during a TLS handshake. Compare profiles on each connection. Some examples contain deliberate errors.'),
  settings,note,map,preview,check,reset,error);
 const current=()=>sniDraft(choice.value,profile.value);
 function render(){
  const row=current();
  code.textContent=row.text;
  map.replaceChildren(describe(row));
  reset.hidden=!candidate(row);
  error.textContent=note.textContent='';
 }
 function populate(key='standard'){
  const options=cases.filter(row=>row.group===group.value);
  choice.replaceChildren();
  let section;
  for(const row of options){
   const title=(stackExamples.includes(row)?combinedSections:sections)[row.id.slice(row.group.length+1)];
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
  catch{error.textContent='Unable to verify the TLS profiles. Review the draft and retry.'}
  finally{check.disabled=false}
 };
 populate();
}
