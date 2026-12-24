// Read-only diagnostics on a fresh copy of a reviewed configuration merge.
// No trace or request fields are added to the review or its downloads.
const el=(tag,text='')=>{
 const node=document.createElement(tag);
 node.textContent=text;
 return node;
};
const outcomes={
 POOL:'Configured pool',NO_MATCH:'No matching virtual server',AMBIGUOUS:'Listener selection is uncertain',
 DISABLED:'Selected listener disabled',REJECT:'Configured to reject',FORWARD:'Forwarding listener',
 NO_POOL:'No static pool',EMPTY_POOL:'Empty pool',NO_CANDIDATES:'No enabled candidates',
 UNRESOLVED_POOL:'Unresolved pool reference',UNRESOLVED_POLICY:'Policy routing unresolved'
};
const states={
 CHANGED:'Modeled path changed',UNCHANGED:'Modeled path unchanged',
 INDETERMINATE:'Path uncertain',NOT_RUN:'Proposed path unavailable'
};
async function digest(text){
 const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(text));
 return Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,'0')).join('');
}
function addressMatches(input,canonical,domain){
 const [ip,rd='0']=input.split('%');
 if(Number(rd)!==domain)return false;
 if(ip===canonical)return true;
 // Compare IPv6 spellings locally, including IPv4-mapped addresses.
 return ip.includes(':')&&canonical.includes(':')&&
  new URL('http://['+ip+']/').hostname===new URL('http://['+canonical+']/').hostname;
}
async function matches(draft,original,tx,request){
 const q=tx.flow?.request;
 if(!q||tx.mode!=='merge'||tx.strict!==true||tx.native_verified!==false||
    tx.target_version!==original.target_version||tx.forward_status!==original.forward_status||
    !Object.hasOwn(states,tx.flow.status)||!tx.flow.before||
    (tx.flow.status==='NOT_RUN')!==(tx.forward_status==='FAIL')||
    (tx.flow.status==='NOT_RUN')!==!tx.flow.after||
    !addressMatches(request.source,q.source,q.route_domain)||
    !addressMatches(request.destination,q.destination,q.route_domain)||
    request.protocol!==q.protocol||request.port!==q.port||request.vlan!==q.vlan||
    request.hostname!==q.hostname||request.uri.split('?')[0]!==q.path||
    request.uri.includes('?')!==q.query_supplied)return false;
 // Flow warnings can change the diagnostic report's rollback gate. Bind
 // the two merge inputs, never transfer a rollback result between reports.
 const [baseline,proposal]=await Promise.all([digest(draft.baseline),digest(draft.proposal)]);
 return [original,tx].every(report=>{
  const hashes=report.change_report?.sha256;
  return hashes?.baseline===baseline&&hashes.proposal===proposal&&hashes.network===null;
 });
}

function path(id,title,trace){
 const box=el('section');
 box.id=id;
 box.append(el('strong',title));
 if(!trace){
  box.append(el('p','The merge failed. Correct the configuration before tracing the proposed path.'));
  return box;
 }
 const {outcome,virtual,pool,members,match}=trace;
 if(!Object.hasOwn(outcomes,outcome))throw Error();
 box.append(el('p',outcomes[outcome]));
 if(virtual)box.append(el('p','Virtual server · '+virtual));
 if(match)box.append(el('p','Destination /'+match.destination_prefix+' · source /'+match.source_prefix+
  (match.exact_port?' · exact port':' · any port')));
 if(outcome==='AMBIGUOUS'){
  const candidates=[...new Set([...trace.top_candidates,...trace.unresolved_listeners])];
  if(candidates.length)box.append(el('p','Possible listeners · '+candidates.join(', ')));
 }
 if(trace.policy)box.append(el('p','Policy · '+trace.policy+(trace.rule?' · '+trace.rule:'')));
 if(pool)box.append(el('p',(outcome==='UNRESOLVED_POOL'?'Missing pool':'Pool')+' · '+pool));
 if(members.length){
  const list=el('ul');
  for(const m of members.slice(0,5)){
   const host=m.address?.includes(':')?'['+m.address+']':m.address;
   list.append(el('li',m.member+' · '+(host?host+':'+m.port:'address unresolved')+(m.admin_disabled?' · disabled':'')));
  }
  box.append(el('p','Configured members · '+trace.member_count),list);
  if(trace.member_count>5)box.append(el('p','Only the first five are shown.'));
 }
 for(const warning of trace.warnings)box.append(el('p',warning));
 return box;
}

export function mountFlow(panel,{draft,original,current,inspectFlow}){
 const fields=el('div'),optional=el('div'),protocol=el('select');
 fields.className='flowFields';
 optional.className='flowFields flowOptional';
 function field(group,key,title,value='',node=el('input')){
  const label=el('label',title);
  node.id='vFlow'+key;
  node.autocomplete='off';node.spellcheck=false;
  node.value=value;
  label.append(node);group.append(label);
  return node;
 }
 const source=field(fields,'Source','Source IP','192.0.2.25');
 const destination=field(fields,'Destination','Destination IP','198.51.100.91');
 const port=field(fields,'Port','Destination port','443');
 port.inputMode='numeric';
 for(const name of ['tcp','udp','sctp'])protocol.add(new Option(name.toUpperCase(),name));
 field(fields,'Protocol','Protocol','tcp',protocol);
 const vlan=field(optional,'Vlan','Ingress VLAN');
 vlan.placeholder='/Common/frontend';
 const hostname=field(optional,'Hostname','HTTP hostname');
 hostname.placeholder='shop.example.invalid';
 const uri=field(optional,'Uri','Request URI');
 uri.placeholder='/checkout';
 const button=el('button','Trace request'),status=el('p'),output=el('div');
 button.id='vFlowRun';button.type='button';
 status.id='vFlowStatus';status.setAttribute('role','status');
 output.id='vFlowResult';
 panel.append(el('p','Compare a new connection before and after this merge. Replace the sample IPs as needed. For route domain 8, for example, append %8 to both IPs.'),
  fields,el('p','Optional fields · Use a full VLAN path for restricted listeners. Use synthetic HTTP values without secrets.'),
  optional,el('p','No packets are sent. This model cannot verify live health, TLS, persistence, security enforcement or which member receives traffic. It does not run iRules. Your configuration review stays separate.'),
  button,status,output);
 let revision=0;
 function request(){
  const tcp=protocol.value==='tcp';
  return {source:source.value.trim(),destination:destination.value.trim(),
   port:/^[0-9]+$/.test(port.value)?Number(port.value):0,protocol:protocol.value,vlan:vlan.value.trim(),
   hostname:tcp?hostname.value.trim():'',uri:tcp?uri.value:''};
 }
 function clear(){
  revision++;
  hostname.disabled=uri.disabled=protocol.value!=='tcp';
  output.replaceChildren();
  status.textContent='Request changed. Trace again to see the new path.';
 }
 for(const field of [source,destination,port,protocol,vlan,hostname,uri])field.oninput=clear;
 button.onclick=async()=>{
  if(button.disabled)return;
  output.replaceChildren();
  const token=++revision,q=request(),raw=JSON.stringify(q);
  const fresh=()=>token===revision&&current()&&JSON.stringify(request())===raw;
  if(!current()){
   status.textContent='The merge changed. Verify it again before tracing.';
   return;
  }
  button.disabled=true;
  status.textContent='Tracing locally…';
  try{
   const tx=await inspectFlow(raw);
   if(!fresh())return;
   const input=tx.findings?.find(f=>f.source==='flow'&&f.code==='INPUT');
   if(input){
    status.textContent=input.message;
    return;
   }
   if(!await matches(draft,original,tx,q))throw Error();
   if(!fresh())return;
   const f=tx.flow;
   const cards=el('div');
   cards.className='flowPaths';
   cards.append(path('vFlowBefore','Before',f.before),path('vFlowAfter','Proposed',f.after));
   output.append(cards);
   if(f.after&&typeof f.rollback?.matches_modeled_path==='boolean'){
    output.append(el('p',f.rollback.matches_modeled_path?
     'The modeled rollback path matches the original for this request only. This cannot establish full restoration.':
     'The modeled rollback path differs from the original for this request. Review the inverse.'));
   }
   status.textContent=states[f.status]+(f.after&&f.review?' · review the trace':'');
  }catch{
   if(fresh())status.textContent='Could not confirm this request against the reviewed merge. Check inputs and retry on localhost or HTTPS.';
  }finally{
   button.disabled=false;
   if(token===revision&&!fresh())status.textContent='Inputs changed. Repeat verification and trace again.';
  }
 };
}
