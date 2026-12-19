const flowFields={source:'flowSrc',destination:'flowDst',port:'flowPort',protocol:'flowProtocol',hostname:'flowHost',uri:'flowUri',vlan:'flowVlan'};
function flowState(){
 $('flowInputs').hidden=!$('flowEnabled').checked;
 $('flowHost').disabled=$('flowUri').disabled=$('flowProtocol').value!=='tcp';
}
function fillFlow(data){
 $('flowEnabled').checked=!!data;
 for(const [k,id] of Object.entries(flowFields))$(id).value=data?.[k]??(k==='protocol'?'tcp':'');
 flowState();
}
function requestFlow(){
 if(!$('flowEnabled').checked)return '';
 const data={};
 for(const [k,id] of Object.entries(flowFields)){
  const input=$(id);
  if(input.disabled)continue;
  const raw=input.value.trim();
  if(k==='port')data.port=/^[0-9]+$/.test(raw)?Number(raw):null;
  else if(raw)data[k]=raw;
 }
 return JSON.stringify(data)
}
$('flowEnabled').onchange=()=>{flowState();resetResult()};
for(const id of Object.values(flowFields)){
 const input=$(id);input.autocomplete='off';input.spellcheck=false;
 input.oninput=()=>{flowState();resetResult()};
}
function showFlow(out,f){
 const box=el('section','');box.id='flowResult';
 const row=el('div','');row.className='row';
 const tag=el('span',({BASELINE:'Baseline only',NOT_RUN:'Proposed trace skipped',INDETERMINATE:'Decision uncertain',CHANGED:'Trace changed',UNCHANGED:'Trace unchanged'})[f.status]);
 tag.className='flowLabel';tag.dataset.review=f.review;
 row.append(el('h3','Traffic flow'),tag);box.append(row);
 if(f.status==='NOT_RUN')box.append(el('p','The change failed or was cancelled. Only the original path is shown.'));
 if(f.after&&f.before.pool&&f.after.pool){
  const msg=f.before.pool===f.after.pool?'Pool stays on '+f.after.pool:f.before.pool+' → '+f.after.pool;
  box.append(el('strong',msg));
 }
 const names={POOL:'Pool',NO_MATCH:'No matching listener',AMBIGUOUS:'Uncertain match',DISABLED:'Disabled',REJECT:'Reject',FORWARD:'Forward',NO_POOL:'No static pool',EMPTY_POOL:'Empty pool',NO_CANDIDATES:'No enabled members',UNRESOLVED_POLICY:'Policy unresolved',UNRESOLVED_POOL:'Pool unresolved'};
 const table=el('table','');table.className='flowTable';
 const heading=table.createTHead().insertRow();
 for(const name of (f.after?['Stage','Before','Proposed']:['Stage','Baseline']))heading.append(el('th',name));
 const body=table.createTBody();
 function line(title,format){
  const a=format(f.before),b=f.after&&format(f.after);
  if(!a&&!b)return;
  const tr=body.insertRow();tr.append(el('th',title),el('td',a||'—'));
  if(f.after){
   tr.append(el('td',b||'—'));
   if(a!==b)tr.className='changed'
  }
 }
 function endpoint(m){
  const addr=m.address?.includes(':')?'['+m.address+']':m.address||'?';
  return addr+':'+m.port+(m.admin_disabled?' · disabled':'')
 }
 line('Outcome',t=>names[t.outcome]||t.outcome);
 line('Virtual',t=>t.virtual);
 line('Policy',t=>t.policy);
 line('Rule',t=>t.rule||(t.policy&&t.outcome==='POOL'?'Default pool':''));
 line('Pool',t=>t.pool);
 line('Members',t=>t.members.slice(0,5).map(endpoint).join('\n')+(t.members.length>5?'\n+ '+(t.members.length-5)+' more':''));
 line('SNAT',t=>t.snat?.pool||t.snat?.type);
 line('Persist',t=>t.persistence?.map(p=>p===t.default_persistence?p+' (default)':p).join('\n'));
 line('Fallback',t=>t.fallback_persistence);
 line('Forwarding',t=>t.mode);
 box.append(table);
 for(const msg of new Set([...f.before.warnings,...(f.after?.warnings||[])])){
  const p=el('p',msg);p.className='flowWarn';box.append(p)
 }
 if(f.rollback){
  const p=el('strong',f.rollback.matches_modeled_path?'Your rollback restores this modeled path.':'Your rollback leaves a different modeled path.');
  if(!f.rollback.matches_modeled_path)p.className='flowWarn';
  box.append(p)
 }
 const extra=el('details','');extra.append(el('summary','Listener and policy decisions'));
 function describe(title,t){
  const text=el('p','');text.append(el('strong',title));extra.append(text);
  const note=s=>extra.append(el('p',s));
  if(t.match)note(t.match.destination+' · Destination /'+t.match.destination_prefix+' · Source /'+t.match.source_prefix+' · '+(t.match.exact_port?'Exact port':'Any port')+' · '+t.matching_listeners+' matching');
  else note(t.matching_listeners+' matched · '+t.unresolved_count+' unresolved');
  if(t.top_candidates?.length>1)note('Tied candidates · '+t.top_candidates.join(', '));
  if(t.unresolved_listeners?.length)note('Unresolved · '+t.unresolved_listeners.join(', '));
  for(const rule of t.rules_checked){
   note('Rule '+rule.ordinal+' · '+rule.rule+' · '+(rule.matched?'Matched':'No match'));
   for(const c of rule.conditions)note(c.field+' · '+(c.negated?'not ':'')+c.operator+(c.case_sensitive?' · case sensitive':'')+' · '+(c.matched?'Matched':'No match'));
  }
  if(t.rules_truncated)note('First 64 rule decisions shown.');
  if(t.default_pool)note('Default pool · '+t.default_pool);
  if(t.irules?.length)note('iRules · '+t.irules.join(', '));
  if(t.profiles?.length)note('Profiles · '+t.profiles.join(', '));
  if(t.load_balancing)note('Balancing · '+t.load_balancing);
  if(t.snat?.addresses)note('SNAT addresses · '+t.snat.addresses.join(', '));
  if(t.members.length){
   note('Address translation '+(t.translate_address?'on':'off')+' · Port translation '+(t.translate_port?'on':'off'));
   for(const m of t.members)note(m.member+' → '+endpoint(m));
  }
 }
 describe('Baseline',f.before);
 if(f.after)describe('Proposed',f.after);
 if(f.rollback)describe('Your rollback',f.rollback.trace);
 box.append(extra,el('small',f.scope));out.append(box)
}
