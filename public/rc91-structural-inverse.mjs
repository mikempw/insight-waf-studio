// Offline exercise only. A successful delete replay preserves the REVIEW and
// cannot authorize a change or demonstrate restoration of a running system.
import {matrixLookup} from './rc88-full-lookup.mjs';
import {modeledBaseline} from './merge-generator.mjs';

const version='17.5.1.6',build='0.0.25';
const hash=async text=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',
 new TextEncoder().encode(text))),v=>v.toString(16).padStart(2,'0')).join('');
const check=v=>{if(!v)throw Error('Incomplete offline rehearsal')};
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const tiers=[
 ['ltm virtual','gtm wideip a','gtm wideip aaaa','gtm wideip mx','gtm wideip srv','gtm wideip naptr','gtm wideip cname'],
 ['ltm rule','ltm policy','gtm link','security firewall policy','apm profile access'],
 ['ltm snatpool','gtm pool a','gtm pool aaaa','gtm pool mx','gtm pool srv','gtm pool naptr','gtm pool cname','ltm pool','asm policy','apm policy access-policy','security firewall rule-list'],
 // Remove DNS pools before the servers supplying their virtual members.
 // Server prerequisites (data centers and monitors) must outlive them.
 // Delete imported gateway routes before withdrawing the self IPs
 // that make their next hops directly connected.
 ['gtm server','net route'],
 ['apm policy policy-item'],
 ['apm policy agent ending-deny'],
 ['apm policy customization-group'],
 ['ltm snat-translation','ltm persistence cookie','ltm persistence source-addr','security firewall address-list','ltm node','ltm profile http','ltm profile dns','ltm profile client-ssl','ltm profile server-ssl','net self','gtm datacenter'],
 // Resolver references must outlive the HTTP profiles that use them.
 ['net dns-resolver','apm resource webtop','apm url-filter','ltm lsn-pool','ltm profile analytics','pem policy',
  'security anti-fraud profile','security dos profile','sys url-db url-category','security log profile'],
 ['net vlan','ltm monitor https','ltm monitor http','ltm monitor tcp','gtm monitor tcp','gtm monitor http','gtm monitor https'],
 ['sys application service','cm device-group','auth partition']
];
const flags={blocked:true,eligible:false,rollbackVerified:false,nativeVerified:false,deploymentEnabled:false,alternative:null};
const held=(outcome,message,inverse=null,negativeControls=0)=>Object.freeze({...flags,outcome,message,
 inverse,negativeControls,structuralMatch:outcome==='STRUCTURAL_ONLY'});

// Preserve complete stanzas, including multiline rules. No customer syntax
// is interpreted here. Only pinned matrix declarations can reach this parser.
function stanzas(text){
 const found=new Map();
 for(const stanza of text.split(/(?=^[a-z])/gm)){
  const key=/^(auth partition qa_tenant|[a-z][a-z0-9 -]*(?: \/Common\/[A-Za-z0-9_.-]+)?) \{/.exec(stanza)?.[1];
  check(key&&stanza.endsWith('}\n')&&!found.has(key));
  found.set(key,stanza);
 }
 check([...found.values()].join('')===text);
 return found;
}
function validReport(tx,scope,status,rollback=null,manual=status){
 const {baselineSha256,proposalSha256}=scope;
 const r=tx.change_report,c=tx.coverage,s=r.sha256;
 check(tx.mode==='merge'&&tx.strict===true&&tx.target_version===version&&tx.native_verified===false&&
  tx.network_objects===0&&!tx.error&&tx.status===status&&tx.forward_status==='REVIEW'&&
  r.schema==='bigip-offline/change-review-v1'&&r.strict===true&&r.target===version&&r.mode==='merge'&&
  r.status===status&&r.forward_status==='REVIEW'&&r.decision==='BLOCK'&&
  s.baseline===baselineSha256&&s.proposal===proposalSha256&&s.rollback===rollback&&s.network===null&&
  tx.findings.length===tx.finding_count&&r.finding_count===tx.finding_count&&
  tx.findings.some(f=>f.code==='ROLLBACK_REQUIRED'&&f.source==='rollback')&&
  c.truncated===false&&c.scope==='change_and_dependencies'&&r.coverage_gaps===c.gap_count&&
  c.gap_count===c.gaps.length&&c.gap_count>0&&
  tx.generated_rollback.status==='NOT_RUN'&&r.rollback.generated==='NOT_RUN'&&!tx.generated_rollback.script&&
  tx.manual_rollback.status===(rollback?manual:'NOT_REQUESTED')&&r.rollback.manual===tx.manual_rollback.status);
 for(const gate of [tx.rollback_gate,r.rollback.gate])
  check(gate.required===true&&gate.verified===false&&gate.status==='BLOCKED'&&gate.source===(rollback?'supplied':'generated'));
}
async function known({base,change,modules,version:v=version,build:b=build}){
 check(v===version&&b===build&&['asm,ltm','apm,ltm'].includes(modules)&&base===modeledBaseline(modules)&&
  typeof change==='string'&&change.length>0&&change.length<=32768&&!change.includes('@EPHEMERAL@'));
 const scope={modules,version,build,baselineSha256:await hash(base),proposalSha256:await hash(change)};
 const record=matrixLookup(scope);
 check(record?.exact&&record.native==='ACCEPTED'&&record.strict==='REVIEW'&&!record.template&&!record.rollback);
 const sites=/^gtm server /m.test(change);
 if(sites){
  // Keep new server support confined to these measured declarations.
  // Names or a matching graph alone are insufficient for another proposal.
  const catalogs=[
   async()=>(await import('./rc91-dnswaf-examples.mjs')).dnswafExamples(),
   async()=>(await import('./rc91-dnswafcustom-examples.mjs')).dnswafcustomExamples(),
   async()=>(await import('./rc91-sites-examples.mjs')).sitesExamples(),
   async()=>(await import('./rc91-failover-examples.mjs')).failoverExamples(),
   async()=>(await import('./rc91-failmore-examples.mjs')).failmoreExamples(),
   async()=>(await import('./rc91-queries-examples.mjs')).queriesExamples(),
   async()=>(await import('./rc91-edge-examples.mjs')).edgeExamples(),
   async()=>(await import('./rc91-private-examples.mjs')).privateExamples(),
   async()=>(await import('./rc91-bindings-examples.mjs')).bindingsExamples()
  ];
  let measured=false;
  for(const load of catalogs){
   if((await load()).some(row=>row.text===change)){measured=true;break}
  }
  check(measured);
 }
 const access=/^apm policy (?:policy-item|agent ending-deny|customization-group) /m.test(change);
 if(access){
  const {accessExamples}=await import('./rc91-access-examples.mjs');
  if(!accessExamples().some(row=>row.text===change)){
   const {accessfixExamples}=await import('./rc91-accessfix-examples.mjs');
   if(!accessfixExamples().some(row=>row.text===change)){
    const {tlsstackExamples,tlsfixExamples}=await import('./rc91-tlsstack-examples.mjs');
    check([...tlsstackExamples(),...tlsfixExamples()].some(row=>row.text===change));
   }
  }
 }
 // Restrict explicit mask and timeout handling to measured merge proposals.
 let measuredSource=false;
 if(/^ltm persistence source-addr [^\n]+ (mask|timeout) /m.test(change)){
  const {sourcemaskExamples}=await import('./rc91-sourcemask-examples.mjs');
  const {sourcemoreExamples}=await import('./rc91-sourcemore-examples.mjs');
  measuredSource=[...sourcemaskExamples(),...sourcemoreExamples()].some(row=>row.text===change);
  check(measuredSource);
 }
 if(/^net dns-resolver /m.test(change)){
  const {httpproxyExamples}=await import('./rc91-httpproxy-examples.mjs');
  check(httpproxyExamples().some(row=>row.key==='linked'&&row.text===change));
 }
 let measuredCookie=false;
 if(/^ltm persistence cookie [^\n]+ method /m.test(change)){
  const {cookieprofileExamples}=await import('./rc91-cookieprofile-examples.mjs');
  const {cookielimitsExamples}=await import('./rc91-cookielimits-examples.mjs');
  const {cookiemoreExamples}=await import('./rc91-cookiemore-examples.mjs');
  measuredCookie=[...cookieprofileExamples(),...cookielimitsExamples(),...cookiemoreExamples()].some(row=>row.text===change);
  check(measuredCookie);
 }
 return {scope,record,sites,access,measuredSource,measuredCookie};
}
function plan({base,change,tx},{scope,record,sites,access,measuredSource,measuredCookie}){
 validReport(tx,scope,'REVIEW');
 check(tx.findings.every(f=>f.level==='REVIEW')&&same(record.warnings,[...new Set(tx.findings.map(f=>f.code))]));
 const state=stanzas(base),objects=stanzas(change);
 const names=[...objects.keys()];
 if(names.some(name=>['sys ntp','sys provision sslo','analytics global-settings','sys url-db download-schedule urldb'].includes(name)))
  return {missing:true};
 const r=tx.change_report,ordered=[];
 check(names.length>0&&names.length<=64&&tx.baseline_objects===state.size&&tx.result_objects===state.size+objects.size&&
  r.baseline_objects===state.size&&r.net_changes===objects.size);
 for(const list of [tx.changes,r.changes]){
  check(list.length===names.length&&list.every(c=>c.action==='create'&&objects.has(c.object))&&
   new Set(list.map(c=>c.object)).size===names.length);
 }
 for(const name of names){
  const kind=name==='auth partition qa_tenant'?'auth partition':
   /^([a-z0-9 -]+) \/Common\/[a-zA-Z0-9_.-]+$/.exec(name)?.[1];
  const rank=tiers.findIndex(t=>t.includes(kind));
  check(rank>=0&&!state.has(name));
  if(kind==='gtm server')check(sites);
  if(kind==='net route'){
   // These exact recorded subnet-ID cases can be removed structurally.
   // Keep REVIEW and the blocked rollback gate after the exercise.
   const route=objects.get(name);
   check(/^net route \/Common\/[a-zA-Z0-9_-]+ \{ network [0-9.]+\/2[45] gw [0-9.]+ \}\n$/.test(route)||
    /^net route \/Common\/[a-zA-Z0-9_-]+ \{ network 2001:db8:[0-9a-f]+::\/(?:64|72) gw 2001:db8:[0-9a-f]+:: \}\n$/.test(route));
   check(names.some(s=>s.startsWith('net self '))&&names.some(s=>s.startsWith('ltm virtual ')));
  }
  // For these recorded custom profiles, delete a child before its
  // parent even when the original declaration listed the child first.
  let order=rank;
  if(kind.startsWith('apm policy ')&&kind!=='apm policy access-policy'){
   check(access);
   // The start item references the ending item even when the ending
   // declaration appears first or the policy is declared last.
   if(kind==='apm policy policy-item'&&objects.get(name).startsWith(name+' { caption Start rules { '))
    order-=0.5;
  }
  if(kind==='ltm monitor http'||kind==='ltm monitor https'||kind==='ltm monitor tcp'){
   // The measured monitor types may depend on another custom monitor.
   // A parent must survive every child. Reject cycles and unmeasured depth.
   const parentOf=key=>/ defaults-from (\/Common\/[a-zA-Z0-9_-]+) /.exec(objects.get(key))?.[1];
   const parent=parentOf(name);
   if(parent&&objects.has(kind+' '+parent)){
    const ancestor=parentOf(kind+' '+parent);
    check(ancestor==='/Common/'+kind.slice('ltm monitor '.length)&&!objects.has(kind+' '+ancestor));
    order-=0.5;
   }
  }
  if(kind==='ltm profile client-ssl'||kind==='ltm profile server-ssl'||kind==='ltm profile http'){
   // Remove a child before its custom parent even when the parent was
   // declared first. Resolve only within the same profile type.
   const parentOf=key=>/ defaults-from (\/Common\/[a-zA-Z0-9_-]+) /.exec(objects.get(key))?.[1];
   let key=name;
   const seen=new Set();
   while(parentOf(key)&&objects.has(kind+' '+parentOf(key))){
    check(!seen.has(key)&&seen.size<8);
    seen.add(key);
    key=kind+' '+parentOf(key);
    order-=0.05;
   }
  }
  if(kind.startsWith('ltm persistence ')){
   const builtin=kind==='ltm persistence cookie'?'/Common/cookie':'/Common/source_addr';
   const parentOf=key=>{
    const stanza=objects.get(key);
    // Both the implicit and explicit parent in these cases are built-in.
    // Only the newly created profile is removed, after its virtual server.
    if(measuredCookie&&kind==='ltm persistence cookie'){
     check(stanza&&!/ defaults-from (?!\/Common\/cookie )/.test(stanza));
     return builtin;
    }
    if(measuredSource&&kind==='ltm persistence source-addr'){
     check(stanza&&!/ defaults-from (?!\/Common\/source_addr )/.test(stanza));
     return builtin;
    }
    check(stanza?.startsWith(key+' { defaults-from '));
    const parent=/ \{ defaults-from (\/Common\/[a-zA-Z0-9_]+) \}\n$/.exec(stanza)?.[1];
    check(parent);
    return parent;
   };
   const parent=parentOf(name);
   if(parent!==builtin){
    check(parentOf(kind+' '+parent)===builtin);
    order-=0.5;
   }
  }
  ordered.push({rank:order,name});
  state.set(name,objects.get(name));
 }
 const lines=ordered.sort((a,b)=>a.rank-b.rank).map(({name})=>'delete '+name);
 return {scope,state,lines,undo:lines.join('\n')};
}

// The candidate belongs only to the lab exercise. A missing prior value,
// template, edited input or unknown type never produces a command.
export async function structuralCandidate(input){
 try{
  const snapshot=structuredClone(input);
  const result=plan(snapshot,await known(snapshot));
  return same(input,snapshot)?result.undo??null:null;
 }catch{return null}
}

export async function rehearseStructure(input,inspect){
 try{
  const {base,change,modules}=input;
  check(typeof inspect==='function');
  const binding=await known({...input,base,change,modules});
  const run=async undo=>structuredClone(await inspect({base,change,network:'',strict:true,
   mode:undo?9:1,target:undo?version+'\n'+undo:version}));
  const tx=input.tx?structuredClone(input.tx):await run();
  const {scope,state,lines,undo,missing}=plan({base,change,tx},binding);
  if(missing)return held('MISSING_PRIOR','The lab baseline lacks the original setting. Capture its effective value before rehearsing rollback.');
  const inverse=await hash(undo);
  // A missing attachment or implicit self IP service can affect the
  // proposal even when deleting each new object restores the model.
  const detached=same(binding.record.warnings,['SNI_DETACHED','ROLLBACK_REQUIRED'])&&
   tx.coverage.gap_count===1&&same(tx.coverage.gaps[0].codes,['SNI_DETACHED'])&&
   lines.includes('delete '+tx.coverage.gaps[0].object);
  const implicit=same(binding.record.warnings,['SELF_SERVICE_SCOPE','ROLLBACK_REQUIRED'])&&
   [1,2].includes(tx.coverage.gap_count)&&tx.coverage.gaps.every(g=>
    same(g.codes,['SELF_SERVICE_SCOPE'])&&g.object.startsWith('net self /Common/')&&
    lines.includes('delete '+g.object));
  const forwardOnly=detached||implicit;
  const verify=async (script,status,digest)=>{
   const report=await run(script);
   validReport(report,scope,status,digest,forwardOnly&&status==='REVIEW'?'PASS':status);
   check(same(report.changes,tx.changes)&&same(report.change_report.changes,tx.change_report.changes));
   const m=report.manual_rollback;
   const expected=script.split('\n');
   check(m.coverage.truncated===false&&m.steps.length===expected.length&&
    m.steps.every((s,i)=>s.step===i+1&&s.line===i+1&&s.action==='delete'&&expected[i]==='delete '+s.object&&
     s.status===(status==='FAIL'&&lines.length===1?'FAILED':'STAGED'))&&
    report.change_report.rollback.residual_count===m.residual_objects.length);
   return {m,report};
  };
  const {m,report}=await verify(undo,'REVIEW',inverse);
  check(m.matches_baseline===true&&!m.residual_objects.length&&m.coverage.in_scope===lines.length);
  if(forwardOnly){
   check(m.coverage.gap_count===0&&m.coverage.clear===lines.length&&same(m.coverage.gaps,[])&&
    same(report.coverage,tx.coverage)&&same(report.findings.map(f=>[f.code,f.source,f.object,f.level]),
     tx.findings.map(f=>[f.code,f.source,f.object,f.level])));
  }else check(m.coverage.gap_count===tx.coverage.gap_count&&report.findings.some(f=>f.phase==='rollback'&&
    ['STRICT_COVERAGE','UNDO_STRUCTURE_ONLY'].includes(f.code)));
  for(const [i,s] of m.steps.entries()){
   check(s.action==='delete'&&s.status==='STAGED'&&lines[i]==='delete '+s.object&&state.delete(s.object));
  }
  check([...state.values()].join('')===base);
  const omitted=lines.at(-1).slice(7);
  const broken=lines.length===1?undo+'_missing':lines.slice(0,-1).join('\n');
  const bad=await verify(broken,'FAIL',await hash(broken));
  check(bad.m.matches_baseline===false&&same(bad.m.residual_objects,[omitted])&&
   bad.report.findings.some(f=>f.code==='ROLLBACK_INCOMPLETE'&&f.level==='FAIL'));
  check(input.base===base&&input.change===change&&input.modules===modules&&(!input.tx||same(tx,input.tx)));
  return held('STRUCTURAL_ONLY','Deleting the modeled objects restored the synthetic baseline. An incomplete inverse failed as expected. Strict coverage remains incomplete and live rollback is unverified.',inverse,1);
 }catch{return null}
}
