// Lab receipts describe commands against the two lab inventories. A receipt
// never upgrades the strict result, rollback, or a device-specific decision.
import {boundRecovery} from './rollback-evidence.mjs';
import {lines,rows} from './rc91-tmsh-data.mjs';

export const labBase='#TMSH-VERSION: 17.5.1.6\nsys global-settings { hostname lab.example.invalid }\n';
const textById=new Map(rows.map(([id,indices])=>[id,indices.map(i=>lines[i]).join('\n')]));
const records=new Map(rows.map(([id,indices,code,alternative])=>[textById.get(id),Object.freeze({
 id,count:indices.length,code,alternative:textById.get(alternative)??null,
 outcome:code?'REJECTED':'ACCEPTED',validationOnly:true
})]));
export const ltmExample=textById.get('original-4-forward');
export function pairedLtm(text){
 if(typeof text!=='string'||text.length>32768)return null;
 // Transport framing only. Retain whitespace, order, names and all arguments.
 return records.get(text.replaceAll('\r\n','\n').replace(/\n$/,''))??null;
}

// Allow a complete LTM service draft to reach the parser without fabricating
// customer objects. Reject scripts, transaction boundaries and mixed edits.
export function serviceDraft(text){
 if(typeof text!=='string'||text.length>32768)return false;
 const batch=text.replaceAll('\r\n','\n').replace(/\n$/,'').split('\n');
 return batch.length>=2&&batch.length<=64&&batch.every(line=>
  /^create ltm (?:monitor https|pool|node|virtual) \/Common\/[\w.-]+ [a-zA-Z0-9._:/{} -]{1,1024}$/.test(line))&&
  batch.some(line=>line.startsWith('create ltm pool '))&&batch.some(line=>line.startsWith('create ltm virtual '));
}
const risks=new Set(['POOL_PRIORITY_CAPACITY','MONITOR_ZERO','MONITOR_TIMING','RATE_MASK_SCOPE',
 'UDP_CLIENTSSL_REVIEW','UDP_SERVERSSL_REVIEW']);
const protocolFailures=new Map([
 ['ltm virtual',new Set(['UDP_TCP_PROFILE','TCP_UDP_PROFILE','UDP_HTTP_PROFILE',
  'TCP_CONTEXT_INCOMPLETE','HTTP_CONTEXT_INCOMPLETE','SSL_CONTEXT','HTTP2_TLS_COMPATIBILITY','TLS_TRANSPORT_CONTEXT',
  'HTTP2_SERVER_ONLY','HTTP2_HTTP_REQUIRED','HTTP2_CLIENT_SSL','ONECONNECT_CONTEXT','FASTL4_CONFLICT','FASTL4_SPLIT_CONTEXT'])],
 ['ltm pool',new Set(['POOL_MEMBER_DUPLICATE','ADDRESS_CONFLICT'])]
]);
// Keep the newly recognized HTTP/TCP declarations within the measured
// three-node service. A later deletion cannot hide a different parent,
// a mistyped pool member or an unsupported intermediate listener.
function timedService(batch){
 const [root,second]=batch;
 const family=root?.kind.slice('ltm monitor '.length);
 if(!['http','tcp'].includes(family)||root.kind!=='ltm monitor '+family)return false;
 const inherited=second?.kind===root.kind;
 const count=inherited?7:6;
 if(batch.length<count||batch.length>2*count)return false;
 const created=batch.slice(0,count);
 if(!created.every(c=>c.action==='create'))return false;
 const names=created.map(c=>c.object.slice(c.kind.length+1));
 if(names.some(n=>!/^\/Common\/[a-zA-Z][\w.-]{0,62}$/.test(n)||
    ['/Common/http','/Common/tcp','/Common/https'].includes(n))||new Set(names).size!==count)return false;
 const rootField='defaults-from /Common/'+family+' ';
 if(!root.fields?.startsWith(rootField))return false;
 const timing=root.fields.slice(rootField.length),i=inherited?2:1;
 if(inherited){
  const parent='defaults-from '+names[0];
  const options=timing==='interval 5 timeout 16'?['',' interval 20',' timeout 3']:
   timing==='interval 6 timeout 19'?[' timeout 6',' interval 8 timeout 25']:[];
  if(!options.some(s=>second.fields===parent+s))return false;
 }else if(!['interval 5 timeout 16','interval 5 timeout 5','interval 10 timeout 5'].includes(timing))return false;
 const addresses=[],members=[];
 for(let j=0;j<3;j++){
  const node=batch[i+j];
  if(node.kind!=='ltm node'||!/^address (?:[0-9]{1,3}\.){3}[0-9]{1,3}$/.test(node.fields))return false;
  const ip=node.fields.slice(8);
  addresses.push(ip);
  members.push(names[i+j]+':8080 { address '+ip+' priority-group '+(j===2?5:10)+' }');
 }
 const pool=batch[i+3],vip=batch[i+4];
 if(new Set(addresses).size!==3||pool.kind!=='ltm pool'||vip.kind!=='ltm virtual'||
    pool.fields!=='members add { '+members.join(' ')+' } min-active-members 1 monitor '+names[i-1])return false;
 const dest=/^destination \/Common\/((?:[0-9]{1,3}\.){3}[0-9]{1,3}):80 /.exec(vip.fields);
 if(!dest||addresses.includes(dest[1])||vip.fields.slice(dest[0].length)!==
    'ip-protocol tcp pool '+names[i+3]+' profiles add { /Common/tcp { } /Common/http { } }')return false;
 return batch.slice(count).every((c,j)=>c.action==='delete'&&c.object===created[count-j-1].object);
}

export function timedMonitorCleanup(text){
 const batch=commands(text);
 return !!batch&&timedService(batch)&&batch.some(c=>c.action==='delete'&&c.kind.startsWith('ltm monitor '));
}
export function timedMonitorDraft(text){
 const batch=commands(text);
 return !!batch&&timedService(batch)&&batch.every(c=>c.action==='create');
}

const command=/^(create|modify|delete) ((ltm (?:monitor (?:https?|tcp)|pool|node|virtual|persistence cookie|profile (?:client|server)-ssl)|net (?:vlan|self|route-domain|route)|security firewall (?:address-list|rule-list|policy)) \/Common\/[\w.-]+)(?: ([a-zA-Z0-9._:/{} -]{1,1024}))?$/;
function commands(text){
 if(typeof text!=='string'||!text||text.length>32768)return null;
 const lines=text.replaceAll('\r\n','\n').replace(/\n$/,'').split('\n');
 if(lines.length>64)return null;
 const batch=[];
 for(const line of lines){
  const match=command.exec(line);
  if(!match)return null;
  const [,action,object,kind,fields]=match;
  if(action==='delete'&&fields!==undefined)return null;
  batch.push({action,object,kind,fields});
 }
 if(batch.some(c=>['ltm monitor http','ltm monitor tcp'].includes(c.kind))&&!timedService(batch))return null;
 return batch;
}

// The profile must be created in this batch. Bind the forecast to either
// simple hash edits or a complete service referencing the new profile.
function cookieService(batch){
 const cookies=batch.filter(c=>c.kind==='ltm persistence cookie');
 // Profile-only edits must provide all three fields, refer to the
 // same newly created object, and stay within the measured edit shape.
 if(cookies.length===batch.length&&batch.length<=3){
  const first=batch[0];
  return first.action==='create'&&/^defaults-from \/Common\/cookie method hash cookie-name [a-zA-Z][a-zA-Z0-9_-]{0,62} hash-offset [1-9] hash-length (?:[1-9]|1[0-6])$/.test(first.fields)&&
   batch.slice(1).every(c=>c.action==='modify'&&c.object===first.object&&
    /^cookie-name [a-zA-Z][a-zA-Z0-9_-]{0,62} hash-offset [1-9] hash-length (?:[1-9]|1[0-6])$/.test(c.fields));
 }
 if(cookies.length!==1||!batch.every(c=>c.action==='create')||
   batch.filter(c=>c.kind==='ltm virtual').length!==1)return false;
 const profile=cookies[0],vip=batch.at(-1);
 if(vip.kind!=='ltm virtual'||!profile.fields||!vip.fields)return false;
 const name=profile.object.slice('ltm persistence cookie '.length);
 return /^defaults-from \/Common\/cookie method (?:insert|rewrite|passive|hash) cookie-name [a-zA-Z][a-zA-Z0-9_-]{0,62}(?: mirror enabled| secure enabled httponly enabled)?$/.test(profile.fields)&&
  vip.fields.includes(' profiles add { /Common/tcp { context all } /Common/http { context all } ')&&
  vip.fields.includes(' persist replace-all-with { '+name+' { default yes } } source-address-translation { type automap }')&&
  !vip.fields.includes(' fallback-persistence ');
}

// Do not invent existing nodes, VLANs or custom TLS profiles when replaying
// a service from scratch. Dependencies and field support remain Rust checks.
export function tmshDraft(text){
 const batch=commands(text);
 if(!batch)return false;
 // Preserve the existing single-object wizard path for simple LTM edits.
 if(batch.length===1&&!/^(net |ltm profile |security firewall )/.test(batch[0].kind))return false;
 const acl=batch.some(c=>c.kind.startsWith('security firewall '));
 if(acl&&(batch.length>12||batch.some(c=>c.action==='modify'||!['security firewall address-list',
  'security firewall rule-list','security firewall policy','ltm node','ltm pool','ltm virtual'].includes(c.kind))))return false;
 const created=new Set();
 for(const {action,object} of batch){
  if(action==='create'){
   if(created.has(object))return false;
   created.add(object);
  }else if(!created.has(object))return false;
  else if(action==='delete')created.delete(object);
 }
 return true;
}

// The strict engine reports these lifecycle conflicts even if the final
// object graph is empty. Require both the staged pair and its own finding.
function rejectedPair(batch,f){
 if(f.source!=='candidate')return false;
 const index=batch.findIndex(c=>c.object===f.object&&c.action==='create');
 if(index<0||!batch.slice(index+1).some(c=>c.object===f.object&&c.action==='delete'))return false;
 const {kind,fields=''}=batch[index];
 if(f.code==='MONITOR_BATCH_RECOVERY')
  return (kind==='ltm monitor http'||kind==='ltm monitor tcp')&&f.level==='FAIL'&&
   f.f5_reference?.message_id==='01020036'&&batch[f.line-1]?.object===f.object&&batch[f.line-1]?.action==='delete';
 if(f.code==='HTTPS_MONITOR_BATCH_RECOVERY')
  return kind==='ltm monitor https'&&f.level==='FAIL'&&f.f5_reference?.message_id==='01020036';
 if(f.code==='VLAN_DELETE_ORDER')
  return kind==='net vlan'&&f.level==='FAIL'&&f.f5_reference?.message_id==='01070623'&&
   batch[f.line-1]?.object===f.object&&batch[f.line-1]?.action==='delete';
 if(f.level!=='REVIEW')return false;
 if(f.code==='VLAN_BATCH_RECOVERY')return kind==='net vlan'&&/(?:^| )tag \d+(?: |$)/.test(fields);
 return f.code==='CLIENT_SSL_BATCH_RECOVERY'&&kind==='ltm profile client-ssl'&&
  !fields.includes('defaults-from')&&/(?:^| )cert /.test(fields)&&/(?:^| )key /.test(fields);
}
// A later delete or modify can hide a missing reference from the final-state
// graph. In that case, forecast only the reference forms the lab exercised.
// Unknown here does not mean MCPD rejected the intermediate state.
// Only canonical stock names qualify an overwritten monitor list as
// self-contained. Do not treat the first entry as the entire dependency set.
function knownMonitorPrefix(tokens,index,created){
 const stock=name=>['/Common/http','/Common/tcp','/Common/https'].includes(name);
 const known=name=>stock(name)||['http','https','tcp'].some(kind=>created.has('ltm monitor '+kind+' '+name));
 const first=tokens[index+1];
 if(first!=='min'){
  if(!known(first))return false;
  for(let i=index+2;tokens[i]==='and';i+=2)if(!known(tokens[i+1]))return false;
  return true;
 }
 const end=tokens.indexOf('}',index+5),n=tokens[index+2];
 if(tokens[index+3]!=='of'||tokens[index+4]!=='{'||end<0||!/^[1-9][0-9]*$/.test(n))return false;
 const names=tokens.slice(index+5,end);
 return Number(n)<=names.length&&names.every(stock)&&new Set(names).size===names.length;
}

function missingPoolCheck(fields){
 const match=/^monitor (?:min [1-9][0-9]* of \{ \/Common\/http (\/Common\/[\w.-]+) \}|\/Common\/http and (\/Common\/[\w.-]+))$/.exec(fields);
 return match?.[1]??match?.[2];
}
function conjunctionInList(fields){
 return /^monitor min [12] of \{ \/Common\/http and \/Common\/tcp \}$/.test(fields);
}

function transientReferencesKnown(batch){
 const last=new Map(batch.map(({object},i)=>[object,i]));
 const created=new Set();
 for(const [i,{kind,object,action,fields=''}] of batch.entries()){
  if(action==='delete'){created.delete(object);continue}
  if(last.get(object)>i){
   const tokens=fields.split(' ');
   if(kind==='ltm profile client-ssl'||kind==='ltm profile server-ssl'){
    const parent=kind.endsWith('client-ssl')?'/Common/clientssl':'/Common/serverssl';
    if(fields!=='defaults-from '+parent&&
       fields!=='defaults-from '+parent+' cert /Common/default.crt key /Common/default.key')return false;
   }
   if(kind==='net self'){
    const vlan=tokens.indexOf('vlan');
    if(vlan<0||!created.has('net vlan '+tokens[vlan+1]))return false;
   }
   if(kind==='ltm pool'){
    const monitor=tokens.indexOf('monitor');
    if(monitor>=0&&!knownMonitorPrefix(tokens,monitor,created))return false;
    for(const word of tokens){
     if(!word.includes(':'))continue;
     const member=/^(\/Common\/[\w.-]+):\d+$/.exec(word);
     if(!member||!created.has('ltm node '+member[1]))return false;
    }
   }
   if(kind==='ltm virtual'){
    for(const [j,word] of tokens.entries()){
     if(['pool','last-hop-pool'].includes(word)&&!created.has('ltm pool '+tokens[j+1]))return false;
     if(!word.startsWith('/Common/')||['destination','pool','last-hop-pool'].includes(tokens[j-1]))continue;
     if(tokens[j+1]==='{'){
      if(!['/Common/tcp','/Common/udp','/Common/http','/Common/clientssl','/Common/serverssl','/Common/cookie'].includes(word)&&
         !created.has('ltm profile client-ssl '+word)&&!created.has('ltm profile server-ssl '+word))return false;
     }else if(!created.has('net vlan '+word))return false;
    }
   }
  }
  if(action==='create')created.add(object);
 }
 return true;
}
async function sha(text){
 const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(text));
 return Array.from(new Uint8Array(bytes),n=>n.toString(16).padStart(2,'0')).join('');
}

const restoreBinding='5314cc8d463038527070a4fbfbe753100057feb325da0ad0ec171ce0284ee279';
const editBinding='131e969647f70d4698712ff1393ea09619d3f376edf9038e6cf707fa69be744b';
const orderBinding='a321716c85926ba5ee15ce380734de12adbacee406d298c52b2933733140f6cb';
const transientBinding='9e982b563e6dd2d7aa8294db26b2dc2cf636af5d5306da1b5f89950bd2fd17af';
const protocolBinding='9b3220ab698d3cdcce94ec39b830bbe4b2ce5dadd29dd090ed5981c66b70f771';
const outcomes=new Map([['A','ACCEPTED'],['R','MCPD_REJECTED'],['?','INCONCLUSIVE']]);
// Separate evidence from prediction. A discarded cleanup says nothing about
// the forward-only transaction, a different baseline, or committed recovery.
const references={
 fpcookie:['3e5ec8e2255b736b1a00943f9161e8ab49dbd52d8d486f49da57a3a11936a2f7',28,()=>import('./rc91-cookie-data.mjs')],
 availability:['553cc49670f18905ba567f53be73fe6518f7b8965ef57d4b19b89535b14f5b6e',52,()=>import('./rc91-availability-data.mjs')],
 priorityedit:['ba2c222e7e373bb8d8eebf3e587c395680db6f63535d48c6b3b2fb769a4d8482',56,()=>import('./rc91-priorityedit-data.mjs')],
 dnat:['f7135fb3c9c3f15602392c2a88a4c0a5cb0e8bf1828792730aa79e19a1e00ae3',48,()=>import('./rc91-dnat-data.mjs')],
 dnatwords:['dbf44d55aacc22d2f160bf462b85eef58e6ec79a146f79708b24194fcfa41728',30,()=>import('./rc91-dnatwords-data.mjs')],
 backlog:['193aa8471d9a1ecaca843f8e5f6f0ba5772081ea0320a8700ca454ce3a986d18',37,()=>import('./rc91-backlog-data.mjs')],
 quorum:['93ca3945fdae070983a62176bfa1d0bac90ebd30dd62e9a89132ca4af6c9359e',29,()=>import('./rc91-quorum-data.mjs')],
 threshold:['500500500c0ac6aa4159ae31f5fc4fb7e7b46b16425569ecd83400b33b4dd370',16,()=>import('./rc91-threshold-data.mjs')],
 transient:[transientBinding,20,()=>import('./rc91-transient-data.mjs')],
 protocol:[protocolBinding,24,()=>import('./rc91-protocol-data.mjs')],
 order:[orderBinding,20,()=>import('./rc91-order-data.mjs')],
 edit:[editBinding,44,()=>import('./rc91-edit-data.mjs')],
 restore:[restoreBinding,16,()=>import('./rc91-restore-data.mjs')]
};
export const pairedTransient=text=>pairedEvidence(text,'transient');
export const pairedCookie=text=>pairedEvidence(text,'fpcookie');
export const pairedProtocol=text=>pairedEvidence(text,'protocol');
export const pairedOrder=text=>pairedEvidence(text,'order');
export async function pairedEdit(text){
 if(typeof text!=='string'||text.length>32768)return null;
 if(text.startsWith('create net vlan ')&&text.includes(' min-active-members '))
  return pairedEvidence(text,text.includes(' priority-group 10 session user-enabled state user-up ')?'availability':'priorityedit');
 if(/ translate-(address|port) /.test(text))
  return await pairedEvidence(text,'dnat')??await pairedEvidence(text,'dnatwords');
 return await pairedEvidence(text,'edit')??await pairedEvidence(text,'restore')??
  await pairedEvidence(text,'quorum')??await pairedEvidence(text,'threshold')??await pairedEvidence(text,'backlog');
}
async function pairedEvidence(text,kind){
 try{
  const batch=commands(text);
  const [binding,size,load]=references[kind];
  const protocol=kind==='protocol'||kind==='fpcookie',order=kind==='order',priority=kind==='priorityedit'||kind==='availability';
  const edit=priority||['edit','restore','quorum','threshold','backlog','dnat','dnatwords'].includes(kind);
  if(!batch||!/^[a-f0-9]{64}$/.test(binding))return null;
  const {default:data}=await load();
  // Snapshot before digesting. Do not return references to the shared module.
  const encoded=JSON.stringify(data);
  if(encoded.length>(edit?32768:16384)||await sha(encoded)!==binding)return null;
  const index=JSON.parse(encoded);
  const {version,build,started,finished,recordedAt,profiles,rows}=index;
  const purpose='paired-'+kind+'-reference';
  if(index.schema!==1||index.purpose!==purpose||index.status!=='HOLD'||
    version!=='17.5.1.6'||build!=='0.0.25'||!Number.isSafeInteger(started)||!Number.isSafeInteger(finished)||
    started<=0||started>=finished||finished-started>1800000||new Date(finished).toISOString()!==recordedAt||
    JSON.stringify(profiles)!=='["asm,ltm","apm,ltm"]'||Object.keys(rows).length!==size||
    index.unchanged!==true||index.validationOnly!==true||
    ['nativeVerified','eligible','deploymentEnabled','rollbackVerified','reentryAuthorized'].some(k=>index[k]!==false))return null;
  const digest=await sha(text.replaceAll('\r\n','\n').replace(/\n$/,''));
  if(!Object.hasOwn(rows,digest))return null;
  const [id,count,bucket,code,pair,target]=rows[digest];
  if(count!==batch.length||pair.length!==2)return null;
  const observations=pair.map(([bucket,code],i)=>Object.freeze({
   profile:profiles[i],bucket,code,outcome:outcomes.get(bucket)
  }));
  if(!observations.every(r=>r.outcome&&(r.bucket==='R'?typeof r.code==='string'&&/^01[0-9a-f]{6}:3$/.test(r.code):r.code===null)))return null;
  const [a,b]=observations;
  const agree=a.bucket===b.bucket&&a.code===b.code;
  if(bucket!==(agree?a.bucket:'?')||code!==(agree?a.code:null))return null;
  const outcome=agree?a.outcome:a.bucket==='?'||b.bucket==='?'?'INCONCLUSIVE':'PROFILE_DISAGREEMENT';
  let alternative=null;
  const position=priority?9:5,detail=rows[digest][6];
  const commandRefused=(['backlog','dnatwords'].includes(kind)&&count===5||kind==='dnat'&&[5,6].includes(count)||
   priority&&count===9)&&agree&&bucket==='?'&&[position+':ERROR',position+':SYNTAX'].includes(detail);
  const syntaxRefused=(kind==='quorum'&&count===5||commandRefused)&&bucket==='?'&&detail===position+':SYNTAX';
  if((protocol||order||edit)&&(bucket==='R'||syntaxRefused||commandRefused)){
   if(!Object.hasOwn(index.examples,target))return null;
   alternative=index.examples[target];
   if(kind==='restore'||(kind==='threshold'&&id.endsWith('-prefix'))){
    const prior=await pairedEvidence(alternative,kind==='restore'?'edit':'quorum');
    if(!prior||prior.id!==target||prior.bucket!=='A')return null;
   }else{
    const corrected=rows[await sha(alternative)];
    if(!corrected||corrected[0]!==target||corrected[1]!==commands(alternative)?.length||
       corrected[2]!=='A'||corrected[3]!==null||JSON.stringify(corrected[4])!=='[["A",null],["A",null]]')return null;
   }
  }
  return Object.freeze({id,count,bucket,code,outcome,observations:Object.freeze(observations),
   ...(kind==='fpcookie'?{cookieTrial:true}:{}),
   ...(commandRefused?{commandRefused:true,position}:{}),
   ...(syntaxRefused?{syntaxRefused:true,position}:{}),
   ...(edit?{edit:true,alternative}:protocol?{alternative}:order?{order:true,alternative}:{}),
   started,finished,recordedAt,version,build,validationOnly:true,unchanged:true,status:'HOLD',
   nativeVerified:false,eligible:false,rollbackVerified:false,reentryAuthorized:false,deploymentEnabled:false});
 }catch{return null}
}

// A modification can replace a bad field and a delete can hide a transient
// conflict. Recheck the exact prefix before each such operation. This accepts
// only the local offline worker as a caller-provided evaluator. No transport,
// credentials or device arguments enter this path. Limit work before launching
// the first worker. The largest recorded service case uses ten prefixes.
// A final broken link is a rejection risk. A dangling link in a prefix
// of a single staged cleanup can disappear at submit. Never use this to
// excuse an unrelated error or an invalid standalone rollback command.
function removedLink(tx,batch){
 if(tx.status!=='FAIL'||tx.forward_status!=='FAIL'||tx.change_report.decision!=='BLOCK'||
    tx.rollback_gate.verified!==false||!tmshDraft(batch.map(c=>c.action+' '+c.object+(c.fields?' '+c.fields:'')).join('\n')))return false;
 const errors=tx.findings.filter(f=>f.source==='candidate');
 if(!errors.length||tx.findings.some(f=>f.source!=='candidate'&&!(f.source==='rollback'&&f.code==='ROLLBACK_REQUIRED')))return false;
 return errors.every(f=>{
  const owner=batch[f.line-1];
  if(f.code!=='REMOVED_DEPENDENCY'||f.level!=='FAIL'||owner?.object!==f.object||owner.action!=='create')return false;
  return batch.slice(f.line).some(({kind,action,object})=>{
   if(action!=='delete')return false;
   const name=object.slice(kind.length+1);
   if(kind==='ltm node'&&owner.kind==='ltm pool')return owner.fields?.split(' ').some(w=>w.startsWith(name+':'));
   if(kind==='net vlan'&&owner.kind==='net self')return owner.fields?.endsWith(' vlan '+name+' allow-service none')&&f.message==='Cannot resolve net vlan '+name+' in the loaded files.';
   if(owner.kind!=='ltm virtual')return false;
   if(kind==='ltm pool')return ['pool','last-hop-pool'].some(key=>(' '+owner.fields+' ').includes(' '+key+' '+name+' '));
   return kind==='ltm profile server-ssl'&&owner.fields?.includes(' '+name+' { context serverside }');
  });
 });
}
function singleServiceCleanup(batch){
 const cut=batch.findIndex(b=>b.action==='delete');
 const created=batch.slice(0,cut),undo=batch.slice(cut);
 const kinds=created.map(c=>c.kind).join(',');
 if(cut<5||created.length!==undo.length)return false;
 const [tls,a,b,pool,vip]=created.slice(-5);
 const order=[vip,pool,a,b,tls,...created.slice(0,-5)].map(c=>c.object);
 const first=order.indexOf(undo[0].object);
 if(![1,2,4].includes(first))return false;
 order.unshift(...order.splice(first,1));
 return (kinds==='ltm profile server-ssl,ltm node,ltm node,ltm pool,ltm virtual'||
    kinds==='net vlan,ltm profile server-ssl,ltm node,ltm node,ltm pool,ltm virtual')&&
   created.every(c=>c.action==='create')&&undo.every((c,i)=>c.action==='delete'&&c.object===order[i]);
}
async function checkPrefixes(batch,base,text,inspectPrefix,cleanup){
 const offsets=[];
 let start=0;
 for(const {action} of batch){
  if(start&&action!=='create')offsets.push(start);
  start=text.indexOf('\n',start)+1;
 }
 if(!offsets.length)return true;
 const budget=8*1024*1024;
 if(typeof inspectPrefix!=='function'||offsets.length>12||base.length*offsets.length>budget)return false;
 // Commands are ASCII under commands(). The baseline can contain UTF-8.
 if(new TextEncoder().encode(base).length*offsets.length+offsets.reduce((a,b)=>a+b,0)>budget)return false;
 for(const end of offsets){
  const prefix=text.slice(0,end);
  const report=await inspectPrefix(base,prefix);
  // Avoid recursive evaluation. This loop already covers all earlier steps.
  // A rejected prefix alone never establishes rejection of the entire batch.
  const score=await tmshForecast(report,base,prefix);
  if(score==='ACCEPTANCE_POSSIBLE')continue;
  const partial=commands(prefix);
  if(!(cleanup&&score==='REJECTION_RISK'&&base===labBase&&singleServiceCleanup(batch)&&
    // A node-first batch still has a dangling member after the VIP goes,
    // until the third delete removes the pool.
    partial.filter(c=>c.action==='delete').length<=(batch[batch.length/2].kind==='ltm node'?2:1)&&
    removedLink(report,partial)))return false;
 }
 return true;
}

// A dependency can disappear when a subsequent delete cancels the entire
// change. Forecast only the final validation result in this narrow case.
// Keep the independent change itself blocked and require a corrected draft.
// Scope the service-reference forecast to a self-contained, create-only
// lab batch. Check the actual relation on the owner of the strict finding.
// A name alone cannot establish that a customer inventory lacks a target.
function serviceDependencyRisk(tx,batch){
 if(!['REVIEW','FAIL'].includes(tx.status)||tx.forward_status!==tx.status||
    tx.change_report.decision!=='BLOCK'||tx.rollback_gate?.verified!==false||
    !batch.every(c=>c.action==='create'&&['net vlan','net self','ltm node','ltm pool','ltm virtual'].includes(c.kind))||
    !batch.some(c=>c.kind==='net self')||!batch.some(c=>c.kind==='ltm virtual'))return false;
 const candidate=tx.findings.filter(f=>f.source==='candidate');
 if(candidate.length!==1||tx.findings.length!==2||
    !tx.findings.some(f=>f.source==='rollback'&&f.code==='ROLLBACK_REQUIRED'))return false;
 const [f]=candidate,owner=batch[f.line-1];
 if(owner?.object!==f.object||!owner.fields||f.level!==tx.status)return false;
 if(f.code==='DUPLICATE_NODE_ADDRESS'||f.code==='DUPLICATE_SELF_IP'){
  const node=f.code==='DUPLICATE_NODE_ADDRESS';
  if(f.level!=='FAIL'||owner.kind!==(node?'ltm node':'net self'))return false;
  const addr=c=>/^address ((?:\d{1,3}\.){3}\d{1,3}|[a-fA-F\d]*:[a-fA-F\d:]+)(?:\/\d{1,3})?(?: |$)/.exec(c.fields)?.[1];
  return !!addr(owner)&&batch.some(c=>c.kind===owner.kind&&c.object!==owner.object&&addr(c)===addr(owner));
 }
 if(f.code!=='UNRESOLVED')return false;
 const relations={
  'ltm pool':[['ltm monitor',/ monitor (\/Common\/[\w.-]+)$/]],
  'net self':[['net vlan',/ vlan (\/Common\/[\w.-]+) allow-service none$/]],
  'ltm virtual':[['ltm pool',/ pool (\/Common\/[\w.-]+) profiles add /],
    ['net vlan',/ vlans add \{ (\/Common\/[\w.-]+) \} vlans-(?:enabled|disabled)$/]]
 };
 return relations[owner.kind]?.some(([kind,form])=>{
  const name=form.exec(owner.fields)?.[1];
  if(!name||batch.some(c=>c.object.endsWith(' '+name)))return false;
  if(kind==='ltm monitor'&&['/Common/http','/Common/https','/Common/tcp'].includes(name))return false;
  const message='Cannot resolve '+kind+' '+name;
  return f.message===message+'. Check spelling, partition and companion files.'||
   f.message===message+' in the loaded files.';
 })??false;
}

// The ending virtual server can fail in the staging parser or during
// dependency checking. Do not transfer this diagnosis to a later edit,
// an unresolved customer inventory or an unrelated parser error.
function affinityRisk(tx,batch,matches){
 const last=batch.length-1,listener=batch[last],s=tx.steps[last];
 if(listener.kind!=='ltm virtual'||!listener.fields||!['FAIL','REVIEW'].includes(tx.forward_status)||
    tx.status!==tx.forward_status||tx.change_report.decision!=='BLOCK'||tx.rollback_gate?.verified!==false||
    !batch.every(c=>c.action==='create')||!matches(s,last)||
    !tx.steps.slice(0,last).every((step,i)=>step.status==='STAGED'&&matches(step,i)))return false;
 const rejected=s.status==='FAILED';
 if(rejected?tx.staged_count!==last:s.status!=='STAGED'||tx.staged_count!==batch.length)return false;
 const fields=listener.fields;
 const list=/ profiles add \{ (.+?) \} (?=persist |fallback-persistence |source-address-translation )/.exec(fields)?.[1];
 if(!list)return false;
 const fast=list.includes('/Common/fasthttp {');
 const main=/ persist replace-all-with \{ (.+?) \} (?=fallback-persistence |source-address-translation )/.exec(fields)?.[1]??'';
 const fallback=/ fallback-persistence (\/Common\/[\w.-]+) /.exec(fields)?.[1];
 const source=main.includes('/Common/source_addr {');
 const cookie=main.includes('/Common/cookie {');
 const findings=tx.findings.filter(f=>f.source==='candidate');
 if(!findings.length||!findings.every(f=>f.line===batch.length&&f.object===listener.object&&f.level===tx.status))return false;
 if(rejected){
  if(tx.findings.length!==findings.length||tx.status!=='FAIL'||findings.at(-1).code!=='TRANSACTION')return false;
 }else if(tx.findings.length!==findings.length+1||
  !tx.findings.some(f=>f.source==='rollback'&&f.code==='ROLLBACK_REQUIRED'))return false;
 const first=findings[0];
 switch(first.code){
  case 'PERSIST_PRIMARY_REQUIRED':return !main&&fallback==='/Common/source_addr';
  case 'PERSIST_COOKIE_FALLBACK':return source&&fallback==='/Common/cookie';
  case 'PERSIST_DEFAULT':return source&&cookie&&main.split('default yes').length===3;
  case 'PERSIST_FALLBACK':return source&&fallback==='/Common/source_addr';
  case 'FASTHTTP_SOURCE_PERSISTENCE':return fast&&source;
  case 'FASTHTTP_CONTEXT':return /^\/Common\/fasthttp \{ context (?:client|server)side \}$/.test(list);
  case 'FASTHTTP_PROTOCOL':return fast&&fields.includes(' ip-protocol udp ');
  case 'FASTHTTP_CONFLICT':return fast&&list.split('/Common/').length===3&&/\/Common\/(tcp|http|udp) \{ context all \}/.test(list);
  case 'FASTHTTP_FALLBACK':return fast&&cookie&&fallback==='/Common/source_addr';
  case 'TRANSACTION':return rejected&&first.message==='Duplicate entry in collection operation.'&&
   list==='/Common/fasthttp { context clientside } /Common/fasthttp { context serverside }';
  case 'COOKIE_HTTP':return cookie&&!list.includes('/Common/http {');
  case 'UNRESOLVED':{
   const name=/^Cannot resolve ltm persistence (\/Common\/[\w.-]+)\. Check spelling, partition and companion files\.$/.exec(first.message)?.[1];
   return !!name&&main.startsWith(name+' {')&&!batch.some(c=>c.object.endsWith(' '+name));
  }
  default:return false;
 }
}

// A host-only source, an unaligned subnet and a destination with
// host bits are different errors. Bind each observation to the offending
// create step in an otherwise self-contained lab declaration.
function addressRisk(tx,batch,matches){
 const i=batch.length-1,vip=batch[i],step=tx.steps[i];
 if(vip.kind!=='ltm virtual'||!vip.fields||!batch.every(c=>c.action==='create')||
    !matches(step,i)||tx.status!==tx.forward_status||!['FAIL','REVIEW'].includes(tx.status)||
    tx.change_report.decision!=='BLOCK'||tx.rollback_gate.verified!==false||
    !tx.steps.slice(0,i).every((s,j)=>matches(s,j)&&s.status==='STAGED')||
    tx.findings.length!==2)return false;
 const [f,other]=tx.findings;
 if(f.level!==tx.status||f.source!=='candidate'||f.line!==i+1||f.object!==vip.object)return false;
 const failed=step.status==='FAILED'&&tx.staged_count===i&&other.source==='candidate'&&
  other.code==='TRANSACTION'&&other.line===i+1&&other.object===vip.object;
 const staged=step.status==='STAGED'&&tx.staged_count===batch.length&&other.source==='rollback'&&
  other.code==='ROLLBACK_REQUIRED';
 if(!failed&&!staged)return false;
 const destination=/^destination \/Common\/([\da-fA-F:.]+?)(?::|\.)\d+ /.exec(vip.fields)?.[1];
 const source=/ source ([\da-fA-F:.]+)(?:\/(\d+))? /.exec(vip.fields);
 if(!destination||!source)return false;
 const ipv6=source[1].includes(':');
 const mismatch=ipv6!==destination.includes(':');
 if(f.code==='SOURCE_PREFIX')return mismatch&&source[2]!==undefined;
 if(mismatch||f.level!=='FAIL')return false;
 if(f.code==='DESTINATION_HOST_BITS')return / mask [\da-fA-F:.]+ /.test(vip.fields);
 if(f.code==='SOURCE_LENGTH')return !source[2];
 return f.code==='SOURCE_HOST_BITS'&&source[2]!==undefined&&Number(source[2])<(ipv6?128:32);
}

// Recognize the same two-member service in either a staged setup or a
// supplied inventory. This is a structural check, never a receipt lookup.
function priorityService(base,batch,start,availability=false){
 let lines;
 if(start===8){
  if(base!==labBase||batch.slice(0,8).some(c=>c.action!=='create'))return null;
  lines=batch.slice(0,8).map(c=>c.object+' { '+c.fields.replace(/(interfaces|members|profiles|vlans) add \{/g,'$1 {')
   .replace('persist replace-all-with {','persist {')+' }');
 }else{
  if(!base.startsWith(labBase)||base.length>8192)return null;
  lines=base.slice(labBase.length).replaceAll('\r\n','\n').replace(/\n$/,'').split('\n');
  if(lines.length!==8)return null;
 }
 if(availability){
  // Both levels need configured values. Never substitute a monitor status
  // or an assumed default for an omitted session or state.
  const enabled=' session user-enabled state user-up';
  for(const i of [4,5]){
   if(!lines[i].endsWith(enabled+' }'))return null;
   lines[i]=lines[i].slice(0,-enabled.length-2)+' }';
  }
  for(const priority of ['priority-group 10','priority-group 5']){
   const explicit=priority+enabled+' }';
   if(!lines[6].includes(explicit))return null;
   lines[6]=lines[6].replace(explicit,priority+' }');
  }
 }
 const nodes=[],vlans=[];
 for(let i=0;i<2;i++){
  const vlan=/^net vlan (\/Common\/[\w.-]+) \{ interfaces \{ \d+\.\d+ \{ untagged \} \} \}$/.exec(lines[i]);
  const self=/^net self \/Common\/[\w.-]+ \{ address [a-fA-F0-9.:]+\/\d+ vlan (\/Common\/[\w.-]+) allow-service none \}$/.exec(lines[i+2]);
  const node=/^ltm node (\/Common\/[\w.-]+) \{ address [a-fA-F0-9.:]+ \}$/.exec(lines[i+4]);
  if(!vlan||!self||self[1]!==vlan[1]||!node)return null;
  vlans.push(vlan[1]);nodes.push(node[1]);
 }
 const pool=/^ltm pool (\/Common\/[\w.-]+) \{ min-active-members 1 members \{ (\/Common\/[\w.-]+):(\d{1,5}) \{ priority-group 10 \} (\/Common\/[\w.-]+):(\d{1,5}) \{ priority-group 5 \} \} monitor \/Common\/http \}$/.exec(lines[6]);
 const listener=/^ltm virtual \/Common\/[\w.-]+ \{ destination \/Common\/[a-fA-F0-9.:]+ source [a-fA-F0-9.:]+\/\d+ ip-protocol tcp pool (\/Common\/[\w.-]+) profiles \{ \/Common\/tcp \{ context all \} \/Common\/http \{ context all \} (?:\/Common\/clientssl \{ context clientside \} \} persist \{ \/Common\/cookie \{ default yes \} )?\} source-address-translation \{ type automap \} vlans \{ (\/Common\/[\w.-]+) \} vlans-enabled \}$/.exec(lines[7]);
 if(!pool||nodes[0]===nodes[1]||nodes[0]!==pool[2]||nodes[1]!==pool[4]||pool[3]!==pool[5]||
    !listener||listener[1]!==pool[1]||vlans[0]===vlans[1]||listener[2]!==vlans[0])return null;
 return {pool:'ltm pool '+pool[1],nodes,port:pool[3]};
}

function availabilityMember(fields){
 return /^members modify \{ (\/Common\/[\w.-]+):(\d{1,5}) \{ ([\w -]+) \} \}$/.exec(fields);
}

// Two pool edits can name members found in the supplied service instead of
// nodes created earlier in this batch. Verify the exact pair and net effect
// before allowing the ordinary prefix replay to evaluate that first edit.
function priorMembersKnown(tx,batch,base){
 if(tx.status!=='PASS'||batch.length!==2||!batch.every(c=>c.kind==='ltm pool'&&c.action==='modify'))return false;
 const service=priorityService(base,batch,0,true);
 if(!service)return false;
 const members=new Map();
 for(const {object,fields} of batch){
  const item=availabilityMember(fields);
  if(!item||object!==service.pool||!service.nodes.includes(item[1])||item[2]!==service.port)return false;
  const match=/^(?:session (user-enabled|user-disabled)(?: state (user-up|user-down))?|state (user-up|user-down))$/.exec(item[3]);
  if(!match)return false;
  const before=members.get(item[1])??{session:'user-enabled',state:'user-up'};
  members.set(item[1],{session:match[1]??before.session,state:match[2]??match[3]??before.state});
 }
 const r=tx.change_report;
 const disabled=[...members.values()].filter(m=>m.session==='user-disabled'||m.state==='user-down').length;
 // The configuration can be accepted despite leaving no usable backend.
 // Keep the independent traffic block in the report.
 if(disabled===2&&!(r.decision==='BLOCK'&&r.factors.some(f=>f.code==='NO_BACKEND')&&
   r.pools.some(p=>'ltm pool '+p.pool===service.pool&&p.condition==='NO_BACKEND'&&p.after.addresses===0)))return false;
 if(disabled)
  return r.net_changes===1&&(disabled===2||r.decision==='REVIEW')&&r.sha256.rollback!==null&&
   tx.changes[0]?.action==='update'&&tx.changes[0].object===service.pool;
 return r.decision==='NO_CHANGE'&&r.net_changes===0&&!r.changes.length&&!tx.changes.length&&
  [tx.rollback_gate,r.rollback.gate].every(g=>g.status==='NO_CHANGE'&&g.verified===false&&g.required===false);
}

// A named node may be absent even when the rest of this service was
// created in the batch. That does not authorize a fileless draft.
function availabilityFailure(tx,batch,base,matches){
 if(tx.status!=='FAIL'||![1,9].includes(batch.length))return null;
 const start=batch.length-1,last=batch[start];
 if(last.action!=='modify'||!['ltm node','ltm pool'].includes(last.kind))return null;
 const service=priorityService(base,batch,start,true);
 if(!service)return null;
 const member=last.kind==='ltm pool'?availabilityMember(last.fields):null;
 if(last.kind==='ltm pool'&&(!member||last.object!==service.pool||!service.nodes.includes(member[1])))return null;
 const field=member?member[3]:last.fields;
 if(!/^(session|state) [\w-]+$/.test(field))return null;
 const missing=!member&&!service.nodes.includes(last.object.slice(9));
 const wrong=member&&member[2]!==service.port;
 const line=start+1,r=tx.change_report,[gap]=tx.coverage.gaps;
 if(tx.forward_status!=='FAIL'||tx.staged_count!==start||r.decision!=='BLOCK'||
    tx.rollback_gate.verified!==false||r.rollback.gate.verified!==false||
    !tx.steps.every((s,i)=>matches(s,i)&&s.status===(i===start?'FAILED':'STAGED'))||
    !tx.findings.every(f=>f.object===last.object&&f.line===line&&f.level==='FAIL'&&f.source==='candidate'))return 'UNKNOWN';
 if(missing?tx.coverage.gap_count!==0:tx.coverage.gap_count!==1||
    gap.object!==last.object||gap.source!=='candidate'||gap.line!==line||gap.kind!==last.kind||
    gap.removed!==false||gap.indexed_only!==false||gap.codes.length!==tx.findings.length||
    !tx.findings.every(f=>gap.codes.includes(f.code)))return 'UNKNOWN';
 const issue=tx.findings.find(f=>f.code==='TRANSACTION');
 if(!issue)return 'UNKNOWN';
 if(missing||wrong){
  const message=missing?'Object does not exist at this step.':'Member modify requires an existing pool member.';
  return field==='session user-disabled'&&issue.message===message&&tx.findings.length===1?'REJECTION_RISK':'UNKNOWN';
 }
 const invalid=!member?'Use session user-enabled or user-disabled and state user-up or user-down.':
  field==='session monitor-enabled'||field==='state up'?'Do not replay monitor-owned member session or state.':
  'Unsupported or invalid member edit.';
 return /^(?:session (?:disabled|monitor-enabled)|state (?:disabled|up))$/.test(field)&&tx.findings.length===1&&
  issue.message.startsWith(invalid)?'REJECTION_RISK':'UNKNOWN';
}

async function priorityForecast(tx,batch,base,text,inspectPrefix,matches){
 const start=batch.length>=9?8:0;
 if(![1,2].includes(batch.length-start)||batch[start].kind!=='ltm pool'||batch[start].action!=='modify')return null;
 if(start&&!tmshDraft(text))return null;
 const service=priorityService(base,batch,start);
 if(!service||batch.slice(start).some(c=>c.object!==service.pool||c.action!=='modify'))return null;
 const count=batch.length-start,first=batch[start].fields,last=batch.at(-1).fields;
 const member=/^members modify \{ (\/Common\/[\w.-]+):(\d{1,5}) \{ priority-group (-?\d+) \} \}$/;
 const patch=member.exec(first);
 const monitor=/^monitor (\/Common\/[\w.-]+)$/.exec(first)?.[1];
 const unknown='UNKNOWN',risk='REJECTION_RISK',accepted='ACCEPTANCE_POSSIBLE';
 const staged=(s,i)=>matches(s,i)&&s.status==='STAGED';
 const r=tx.change_report;
 const noChange=r.net_changes===0&&!tx.changes.length&&!r.changes.length&&
  [tx.rollback_gate,r.rollback.gate].every(g=>g.status==='NO_CHANGE'&&g.verified===false&&g.required===false);
 if(tx.status==='PASS'){
  // The generic transient-reference check only sees members created within
  // the batch. Two modifications can also reference a baseline member.
  if(start||count!==2||!patch||typeof inspectPrefix!=='function')return null;
  const next=member.exec(last);
  if(!next||!service.nodes.includes(patch[1])||patch[2]!==service.port||next[1]!==patch[1]||next[2]!==patch[2]||
     ![patch,next].every(m=>/^(0|[1-9]\d*)$/.test(m[3]))||
     tx.forward_status!=='PASS'||tx.findings.length||tx.coverage.gap_count||tx.staged_count!==2||
     tx.coverage.clear!==tx.coverage.in_scope||!tx.steps.every(staged))return unknown;
  const original=patch[1]===service.nodes[0]?'10':'5';
  if(next[3]===original){
   if(!noChange||r.decision!=='NO_CHANGE')return unknown;
  }else if(r.net_changes!==1||r.decision!=='REVIEW'||r.sha256.rollback===null||
     tx.changes[0]?.action!=='update'||tx.changes[0].object!==service.pool)return unknown;
  return await checkPrefixes(batch,base,text,inspectPrefix,false)?accepted:unknown;
 }
 const line=start+1,[gap]=tx.coverage.gaps;
 if(tx.status!==tx.forward_status||tx.rollback_gate.verified!==false||tx.change_report.rollback.gate.verified!==false||
    tx.coverage.gap_count!==1||gap.object!==service.pool||gap.kind!=='ltm pool'||gap.source!=='candidate'||
    gap.indexed_only!==false||gap.removed!==false||gap.line!==line||!tx.steps.slice(0,start).every(staged))return unknown;
 const findings=tx.findings.filter(f=>f.source==='candidate');
 if(!findings.length||gap.codes.length!==findings.length||!findings.every(f=>
   f.level===tx.status&&f.line===line&&f.object===service.pool&&gap.codes.includes(f.code)))return unknown;
 if(tx.status==='FAIL'&&count===1&&tx.change_report.decision==='BLOCK'&&tx.staged_count===start&&
    tx.findings.length===findings.length&&matches(tx.steps[start],start)&&tx.steps[start].status==='FAILED'){
  const failure=findings.find(f=>f.code==='TRANSACTION');
  if(!failure)return unknown;
  if(/^min-active-members -[1-9]\d*$/.test(first)&&findings.length===2&&findings.some(f=>f.code==='POOL_NUMBER'))return risk;
  if(patch&&service.nodes.includes(patch[1])&&findings.length===1){
   if(patch[2]!==service.port&&failure.message==='Member modify requires an existing pool member.')return risk;
   if(patch[2]===service.port&&Number(patch[3])<0&&failure.message.startsWith('Unsupported or invalid member edit.'))return risk;
  }
  return unknown;
 }
 if(!monitor||tx.status!=='REVIEW'||!tx.steps.every(staged)||tx.staged_count!==batch.length||findings.length!==1)return unknown;
 const [f]=findings;
 const blocked=tx.change_report.decision==='BLOCK'&&tx.findings.length===2&&tx.findings.some(x=>
   x.source==='rollback'&&x.level==='REVIEW'&&x.code==='ROLLBACK_REQUIRED');
 const pool=tx.changes.find(c=>c.object===service.pool);
 if(count===1)return blocked&&f.code==='UNRESOLVED'&&f.message.startsWith('Cannot resolve ltm monitor '+monitor+'. ')&&
   pool?.action===(start?'create':'update')&&pool.routing?.monitor?.after===monitor&&
   pool.routing.monitor.before===(start?null:'/Common/http')?risk:unknown;
 if(last!=='monitor /Common/http'||typeof inspectPrefix!=='function'||f.code!=='INTERMEDIATE_REFERENCE'||
    !f.message.includes('ltm monitor '+monitor+','))return unknown;
 if(start){
  if(!blocked||r.net_changes!==8||pool?.action!=='create'||pool.routing?.monitor?.after!=='/Common/http')return unknown;
 }else if(r.decision!=='REVIEW'||tx.findings.length!==1||!noChange)return unknown;
 // Restoration of a monitor in the same batch never validates the broken prefix.
 const lines=text.replaceAll('\r\n','\n').split('\n');
 for(const n of start?[8,9]:[1]){
  const prefix=lines.slice(0,n).join('\n');
  const report=await inspectPrefix(base,prefix);
  const verdict=await tmshForecast(report,base,prefix);
  if(n===8?verdict!==accepted||report.status!=='PASS':verdict!==risk||!report.findings.some(x=>x.code==='UNRESOLVED'))return unknown;
 }
 return 'RESTORED_ONLY';
}

// These priority fixtures separate forward configuration acceptance
// from the unresolved translation and return path. Do not infer the same
// outcome from an arbitrary mixed pool on a partial customer export.
function crossFamilyPriority(tx,batch){
 if(batch.length!==8||batch.some(c=>c.action!=='create')||
    batch.map(c=>c.kind).join(',')!=='net vlan,net vlan,net self,net self,ltm node,ltm node,ltm pool,ltm virtual'||
    tx.status!=='REVIEW'||tx.forward_status!=='REVIEW'||tx.change_report.decision!=='BLOCK'||
    tx.rollback_gate.verified!==false||tx.findings.length!==2)return false;
 const [f,hold]=tx.findings;
 if(f.source!=='candidate'||f.level!=='REVIEW'||f.code!=='POOL_ADDRESS_FAMILY'||
    f.line!==8||f.object!==batch[7].object||hold.source!=='rollback'||hold.code!=='ROLLBACK_REQUIRED')return false;
 const pool=batch[6],listener=batch[7];
 const [a,b]=batch.slice(4,6).map(c=>c.object.slice(9));
 if(pool.fields!=='min-active-members 1 members add { '+a+':8443 { priority-group 10 } '+
    b+':8443 { priority-group 5 } } monitor /Common/http')return false;
 const names=batch.slice(4,6).map(c=>/^address ([\da-fA-F:.]+)$/.exec(c.fields)?.[1]);
 const vip=/^destination \/Common\/([\da-fA-F:.]+?)(?::|\.)80 source ([\da-fA-F:.]+)\/(\d+) ip-protocol tcp pool (\/Common\/[\w.-]+) profiles add \{ \/Common\/tcp \{ context all \} \/Common\/http \{ context all \} \} source-address-translation \{ type automap \} vlans add \{ (\/Common\/[\w.-]+) \} vlans-enabled$/.exec(listener.fields);
 if(!vip||!names.every(Boolean)||'ltm pool '+vip[4]!==pool.object||'net vlan '+vip[5]!==batch[0].object)return false;
 const six=vip[1].includes(':');
 return vip[2].includes(':')===six&&vip[3]===(six?'64':'29')&&names.some(ip=>ip.includes(':')!==six);
}

function unresolvedDraft(tx,batch){
 if(tx.forward_status!=='REVIEW'||tx.status!=='REVIEW'||tx.rollback_gate?.verified!==false||
    tx.findings.length!==2||tx.change_report.decision!=='BLOCK')return false;
 const [finding,hold]=tx.findings;
 if(hold.code!=='ROLLBACK_REQUIRED'||hold.source!=='rollback'||finding.source!=='candidate'||
    finding.code!=='UNRESOLVED'||finding.level!=='REVIEW'||finding.object!==batch.at(-1).object||
    batch.some(({action})=>action==='delete'))return false;
 const {fields='',kind}=batch.at(-1);
 // Ignore unqualified and cross-partition names, ambiguous profile roles,
 // existing inventory and unknown reference types.
 const field={
  'net self':/ vlan (\/Common\/[\w.-]+) allow-service none$/,
  'ltm profile client-ssl':/^defaults-from \/Common\/clientssl cert \/Common\/default.crt key (\/Common\/[\w.-]+\.key)$/,
  'ltm virtual':/(?:^| )profiles add \{ (?:\/Common\/tcp \{ \} )?(\/Common\/[\w.-]+) \{ context clientside \} \}$/,
  'ltm pool':/^members add \{ (\/Common\/[\w.-]+):\d+ \{ \} \}$/
 }[kind];
 const name=field?.exec(fields)?.[1];
 return !!name&&finding.message.startsWith('Cannot resolve ')&&finding.message.includes(' '+name)&&
  !batch.some(b=>b.object.endsWith(' '+name));
}

async function canceledDependency(batch,base,text,inspectPrefix){
 if(base!==labBase||typeof inspectPrefix!=='function'||batch.length>8||!tmshDraft(text))return false;
 const start=batch.findIndex((b,i)=>b.action==='delete'||(b.action==='modify'&&batch[i-1]?.action==='modify'));
 if(start<1)return false;
 const beginning=batch.slice(0,start),end=batch.slice(start);
 const inverse=beginning.filter(c=>c.action==='create').reverse();
 if(beginning.at(-1).action==='modify'){
  const reset=end.shift();
  if(reset.action!=='modify'||reset.object!==beginning.at(-1).object||
     reset.fields!=='profiles replace-all-with { /Common/tcp { } }')return false;
 }
 if(end.length!==inverse.length||!end.every((b,i)=>b.action==='delete'&&b.object===inverse[i].object))return false;
 const prefix=text.split('\n').slice(0,start).join('\n').replace(/\r$/,'');
 const before=await inspectPrefix(base,prefix);
 return unresolvedDraft(before,beginning)&&await tmshForecast(before,base,prefix)==='REJECTION_RISK';
}

// Require a complete TCP/HTTP service with explicit prior translation flags.
// The isolated four-object inventory is synthetic, never a live result.
function translationService(base,batch,edit,resolved){
 let listener;
 if(base===labBase&&batch.length===6){
  if(batch[2].object!=='ltm pool '+resolved)return false;
  listener=batch[3].fields.replace(' profiles add { ',' profiles { ');
 }else{
  if(batch.length!==2||!base.startsWith(labBase)||base.length>8192)return false;
  const lines=base.slice(labBase.length).replaceAll('\r\n','\n').replace(/\n$/,'').split('\n');
  if(lines.length!==4||!lines[0].startsWith('ltm node ')||!lines[1].startsWith('ltm node ')||
     !lines[2].startsWith('ltm pool '+resolved+' { members { ')||
     !lines[3].startsWith(edit.object+' { ')||!lines[3].endsWith(' }'))return false;
  listener=lines[3].slice(edit.object.length+3,-2);
 }
 const [address,options,...extra]=listener.split(' ip-protocol tcp pool ');
 if(extra.length||!/^destination \/Common\/\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}$/.test(address))return false;
 const profiles=resolved+' profiles { /Common/tcp { context all } /Common/http { context all }';
 const settings=' } source-address-translation { type automap } translate-address enabled translate-port enabled';
 return options===profiles+settings||options===profiles+' /Common/clientssl { context clientside }'+settings;
}

// Translation options are validated when the command is staged. A later
// command cannot repair a failed step. A pool reference, by contrast, may
// be replaced before submit. Keep that intermediate reference on review.
async function translationEdit(tx,batch,base,text,inspectPrefix,matches){
 const start=batch.findIndex(c=>c.action==='modify');
 if(![0,4].includes(start)||![1,2].includes(batch.length-start))return null;
 const edit=batch[start],last=batch.at(-1),line=start+1;
 if(edit.kind!=='ltm virtual'||!edit.fields?.startsWith('translate-')||
    last.object!==edit.object||last.action!=='modify')return null;
 // Case, abbreviated forms and boolean aliases were refused at staging.
 // Require the corresponding strict syntax finding for any other literal.
 const invalid=/^(translate-(?:address|port)) (?!enabled$|disabled$)[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$/.exec(edit.fields);
 const repeated=/^(translate-(?:address|port)) disabled \1 enabled$/.test(edit.fields);
 const pool=/^translate-address disabled translate-port disabled pool (\/Common\/[\w.-]+)$/.exec(edit.fields)?.[1];
 if((!invalid&&!repeated&&!pool)||(pool&&tx.status==='PASS'))return null;
 if(start&&(base!==labBase||!tmshDraft(text)||!batch.slice(0,start).every(c=>c.action==='create')||
    batch.slice(0,start).map(c=>c.kind).join()!=='ltm node,ltm node,ltm pool,ltm virtual'))return null;
 const unknown='UNKNOWN',risk='REJECTION_RISK';
 const staged=(s,i)=>matches(s,i)&&s.status==='STAGED';
 const finding=(f,code)=>f.code===code&&f.object===edit.object&&f.source==='candidate'&&
    f.line===line&&f.level===tx.status;
 const [gap]=tx.coverage.gaps;
 if(tx.status!==tx.forward_status||tx.change_report.decision!=='BLOCK'||tx.rollback_gate?.verified!==false||
    tx.change_report.rollback?.gate?.verified!==false||tx.coverage.gap_count!==1||gap.line!==line||
    gap.object!==edit.object||gap.kind!=='ltm virtual'||gap.source!=='candidate'||gap.indexed_only!==false||
    gap.codes.length!==tx.findings.filter(f=>f.source==='candidate').length||
    !tx.findings.every(f=>f.source!=='candidate'||gap.codes.includes(f.code))||
    !tx.steps.slice(0,start).every(staged))return unknown;
 if(tx.steps[start].status==='FAILED'){
  if(tx.status!=='FAIL'||tx.staged_count!==start||!matches(tx.steps[start],start)||
     !tx.findings.some(f=>finding(f,'TRANSACTION'))||
     !tx.steps.every((s,i)=>i<=start||s.step===i+1&&s.line===i+1&&s.action==='command'&&
       s.status==='SKIPPED'&&s.object===''))return unknown;
  if(repeated&&edit===last&&tx.findings.length===1&&
     tx.findings[0].message==='Unexpected or repeated field in command.')return risk;
  if(invalid&&(edit===last||last.fields===invalid[1]+' enabled')&&tx.findings.length===2&&
     tx.findings.some(f=>finding(f,'VIRTUAL_OPTION_SYNTAX')&&f.message.startsWith('For '+invalid[1]+',')))return risk;
  return unknown;
 }
 if(!pool||tx.staged_count!==batch.length||!tx.steps.every(staged)||tx.findings.length!==2||
    !tx.findings.some(f=>f.source==='rollback'&&f.code==='ROLLBACK_REQUIRED'&&f.level===tx.status))return unknown;
 const change=tx.changes.find(c=>c.object===edit.object);
 if(!change||change.action!==(start?'create':'update')||change.line!==batch.length||
    !['translate-address','translate-port'].every(k=>change.routing?.[k]?.after==='disabled'))return unknown;
 if(last===edit)return tx.status==='FAIL'&&change.routing.pool?.after===pool&&tx.findings.some(f=>
    finding(f,'UNRESOLVED')&&f.message.startsWith('Cannot resolve ltm pool '+pool+'.'))?risk:unknown;
 if(tx.status!=='REVIEW'||typeof inspectPrefix!=='function'||tx.change_report.net_changes!==(start?4:1)||
    !tx.findings.some(f=>finding(f,'INTERMEDIATE_POOL')&&f.message.includes('ltm pool '+pool+',')))return unknown;
 const resolved=/^pool (\/Common\/[\w.-]+)$/.exec(last.fields)?.[1];
 if(!resolved||resolved===pool||!translationService(base,batch,edit,resolved))return unknown;
 if(start?change.routing.pool?.after!==resolved:
    change.routing.pool||!['translate-address','translate-port'].every(k=>change.routing[k].before==='enabled'))return unknown;
 const lines=text.replaceAll('\r\n','\n').split('\n');
 for(const n of start?[4,5]:[1]){
  const prefix=lines.slice(0,n).join('\n');
  const report=await inspectPrefix(base,prefix);
  const forecast=await tmshForecast(report,base,prefix);
  if(n===4){
   if(forecast!=='ACCEPTANCE_POSSIBLE'||report.status!=='PASS')return unknown;
  }else if(forecast!==risk||(!start&&report.changes.find(c=>c.object===edit.object)?.routing?.pool?.before!==resolved))
   return unknown;
 }
 // Only the pool reference was restored. Both translation edits remain.
 return 'ACCEPTANCE_POSSIBLE';
}

// Predict from strict Rust/WASM reports. No result lookup or input substitution.
// Only the separately displayed record can claim VE acceptance.
// Classify only the final failing edit of an internally consistent service.
// Earlier failures can be overwritten by a later instruction. Never infer
// a device response from a malformed transaction, a prefix, or an undo.
function serviceEditRisk(tx,batch,matches,empty){
 const c=batch.at(-1),last=batch.length-1;
 if(tx.change_report.decision!=='BLOCK'||tx.rollback_gate?.verified!==false||
    !['FAIL','REVIEW'].includes(tx.status)||tx.status!==tx.forward_status||
    !batch.every(b=>['ltm node','ltm pool','ltm virtual'].includes(b.kind))||
    !batch.some(b=>b.action==='modify')||!tx.steps.every(matches)||
    !tx.steps.slice(0,last).every(s=>s.status==='STAGED'))return false;
 const findings=tx.findings.filter(f=>f.source==='candidate');
 if(!findings.length||tx.findings.some(f=>f.source!=='candidate'&&
   !(f.source==='rollback'&&f.code==='ROLLBACK_REQUIRED'&&f.level===tx.status)))return false;
 const {fields='',kind,object,action}=c;
 if(tx.steps[last].status==='FAILED'&&tx.staged_count===last){
  if(action!=='modify'||!findings.every(f=>f.level==='FAIL'&&f.line===last+1&&f.object===object))return false;
  const staging=findings.find(f=>f.code==='TRANSACTION');
  if(!staging)return false;
  if(kind==='ltm pool'&&findings.length===2&&staging.message==='Invalid settings at this step.'){
   const code=findings.find(f=>f!==staging).code;
   if(code==='POOL_QUEUE_TOGGLE')return /^queue-on-connection-limit [a-z-]+$/.test(fields);
   if(code==='POOL_DOWN_ACTION')return /^service-down-action [a-z-]+$/.test(fields);
   if(code==='POOL_QUEUE_LIMIT')return /^queue-(depth|time)-limit -?[0-9]+$/.test(fields);
   if(code==='POOL_NUMBER')return /^slow-ramp-time -?[0-9]+$/.test(fields);
   if(code==='POOL_RESELECT_LIMIT')return /^reselect-tries [0-9]+$/.test(fields);
  }
  if(kind==='ltm pool'&&fields.startsWith('monitor min ')&&findings.length===2&&
    findings.some(f=>['MONITOR_QUORUM','MONITOR_EXPR'].includes(f.code)))return true;
  if(kind==='ltm pool'&&findings.length===1){
   return fields.startsWith('members modify { ')&&staging.message==='Member modify requires an existing pool member.'||
    fields.startsWith('members add { ')&&staging.message==='Collection entry already exists.';
  }
  return kind==='ltm virtual'&&fields==='source-address-translation { type snat }'&&findings.length===2&&
   findings.some(f=>f.code==='SNAT_POOL');
 }
 if(tx.steps[last].status!=='STAGED'||tx.staged_count!==batch.length||findings.length!==1)return false;
 const [f]=findings;
 if(action==='delete'){
  const owner=batch[f.line-1];
  return kind==='ltm pool'&&f.code==='REMOVED_DEPENDENCY'&&f.level==='FAIL'&&owner?.action==='modify'&&
   owner.kind==='ltm virtual'&&owner.object===f.object&&owner.fields==='pool '+object.slice(9);
 }
 if(f.object!==object||action!=='modify')return false;
 if(kind==='ltm pool'&&f.code==='POOL_QUEUE_MEMBERS'&&f.level==='FAIL'&&
    (fields==='queue-on-connection-limit enabled'||fields.startsWith('members modify { ')))return true;
 if(kind==='ltm pool'&&f.line===last+1){
  if(f.code==='MONITOR_EXPR'&&f.level==='FAIL'&&conjunctionInList(fields))return true;
  const missing=missingPoolCheck(fields);
  if(empty&&missing&&f.code==='UNRESOLVED'&&f.message.includes('ltm monitor '+missing+'.')&&
     !batch.some(b=>b.object.endsWith(' '+missing)))return true;
 }
 if(f.code==='UNRESOLVED'){
  const ref=kind==='ltm pool'?/^monitor (\/Common\/[\w.-]+)$/.exec(fields):
   kind==='ltm virtual'?/^(?:pool |source-address-translation \{ type snat pool )(\/Common\/[\w.-]+)(?: \})?$/.exec(fields):null;
  return !!ref&&(empty||f.level==='FAIL')&&f.message.includes(' '+ref[1]+'.')&&!batch.some(b=>b.object.endsWith(' '+ref[1]));
 }
 if(f.level!=='FAIL')return false;
 if(kind==='ltm pool')return f.code==='MEMBER_RATIO'&&fields.startsWith('members modify { ')&&fields.includes(' ratio 0 ');
 return kind==='ltm virtual'&&protocolFailures.get(kind).has(f.code)&&
   (fields.startsWith('ip-protocol ')||fields.startsWith('profiles replace-all-with { '));
}

// The VE can accept a replacement after a missing reference or protocol
// mismatch. Confirm the exact failing prefix, then keep that prefix blocked.
// A range error is different. Even a later correction cannot clear it.
async function restoredEdit(tx,batch,base,text,inspectPrefix){
 if(base!==labBase||batch.length!==6||typeof inspectPrefix!=='function'||
    !tmshDraft(text)||tx.status!==tx.forward_status||tx.staged_count!==6||
    !batch.slice(0,4).every(c=>c.action==='create')||
    batch.slice(0,4).map(c=>c.kind).join()!=='ltm node,ltm node,ltm pool,ltm virtual')return false;
 const [bad,reset]=batch.slice(4);
 if(bad.action!=='modify'||reset.action!=='modify'||bad.object!==reset.object)return false;
 const tcp='/Common/tcp { context all } /Common/http { context all }';
 const replaced=bad.kind==='ltm pool'&&['monitor /Common/http','monitor /Common/tcp'].includes(reset.fields);
 const expected=replaced&&conjunctionInList(bad.fields)?'MONITOR_EXPR':
  replaced&&missingPoolCheck(bad.fields)?'UNRESOLVED':
  bad.kind==='ltm pool'&&/^monitor \/Common\/[\w.-]+$/.test(bad.fields)&&
  reset.fields==='monitor /Common/http'?'UNRESOLVED':
  bad.kind==='ltm virtual'&&reset.fields==='ip-protocol tcp profiles replace-all-with { '+tcp+' }'?
   (bad.fields==='ip-protocol udp'?'UDP_TCP_PROFILE':
    bad.fields==='profiles replace-all-with { /Common/udp { context all } }'?'TCP_UDP_PROFILE':null):
  bad.kind==='ltm virtual'&&/^source-address-translation \{ type snat pool \/Common\/[\w.-]+ \}$/.test(bad.fields)&&
   reset.fields==='source-address-translation { type automap }'?'UNRESOLVED':null;
 if(!expected)return false;
 if(tx.status==='PASS'){
  if(tx.findings.length||!tx.rollback_gate.verified||tx.coverage.gap_count)return false;
 }else if(tx.status!=='REVIEW'||tx.rollback_gate.verified||tx.findings.length!==2||
   tx.findings[0].code!=='INTERMEDIATE_REFERENCE'||tx.findings[0].object!==bad.object||
   tx.findings[1].code!=='ROLLBACK_REQUIRED')return false;
 for(const count of [4,5]){
  const prefix=text.split('\n').slice(0,count).join('\n').replace(/\r$/,'');
  const report=await inspectPrefix(base,prefix);
  const prediction=await tmshForecast(report,base,prefix);
  if(count===4&&prediction!=='ACCEPTANCE_POSSIBLE')return false;
  if(count===5&&(prediction!=='REJECTION_RISK'||!report.findings.some(f=>
    f.source==='candidate'&&f.code===expected&&f.object===bad.object)))return false;
 }
 return true;
}

// A valid final graph alone says nothing about executing each command
// separately. Re-evaluate the prefixes for these two LTM service shapes.
async function correctedService(tx,batch,base,text,inspectPrefix){
 if(base!==labBase||!tmshDraft(text)||typeof inspectPrefix!=='function'||
    batch.length<6||batch.length>8||tx.status!==tx.forward_status||
    !batch.slice(0,4).every(c=>c.action==='create')||
    batch.slice(0,4).map(c=>c.kind).join()!=='ltm node,ltm node,ltm pool,ltm virtual')return false;
 const [,,pool,vip,...changes]=batch;
 const cleanup=vip.fields.includes(' last-hop-pool '+pool.object.slice(9)+' ')&&
  changes.length===2&&changes[0].action==='delete'&&changes[0].object===pool.object&&
  changes[1].action==='delete'&&changes[1].object===vip.object;
 if(cleanup){
  if(tx.status!=='PASS'||tx.findings.length||!tx.rollback_gate.verified||tx.coverage.gap_count)return false;
 }else{
  if(!changes.every(c=>c.action==='modify'&&c.object===pool.object&&
     /^(queue-on-connection-limit (enabled|disabled)|queue-depth-limit \d+|members modify \{ (?:\/Common\/[\w.-]+:\d+ \{ connection-limit \d+ \} )+\})$/.test(c.fields))||
     tx.status!=='REVIEW'||tx.rollback_gate.verified||!tx.findings.some(f=>f.code==='INTERMEDIATE_QUEUE')||
     !tx.findings.every(f=>f.level==='REVIEW'&&(f.source==='candidate'&&f.code==='INTERMEDIATE_QUEUE'&&f.object===pool.object||
         f.source==='rollback'&&f.code==='ROLLBACK_REQUIRED')))return false;
 }
 let hidden=false;
 const lines=text.split('\n');
 for(let i=4;i<batch.length;i++){
  const prefix=lines.slice(0,i).join('\n').replace(/\r$/,'');
  const report=await inspectPrefix(base,prefix);
  const score=await tmshForecast(report,base,prefix);
  if(score==='ACCEPTANCE_POSSIBLE')continue;
  if(i===4)return false;
  if(score==='REJECTION_RISK'&&report.findings.some(f=>f.source==='candidate'&&
    (cleanup?f.object===vip.object&&f.code==='REMOVED_DEPENDENCY':f.object===pool.object&&f.code==='POOL_QUEUE_MEMBERS'))){
   hidden=true;
  }else if(cleanup||!hidden||report.status!=='REVIEW'||!report.findings.some(f=>f.code==='INTERMEDIATE_QUEUE')||
    report.findings.some(f=>!['INTERMEDIATE_QUEUE','ROLLBACK_REQUIRED'].includes(f.code)))return false;
 }
 return hidden;
}

// Compare only an explicit, self-contained TLS service. Earlier deletions
// can leave a child without its parent until submit. Never extend a combined
// acceptance to an isolated delete or to a supplied rollback.
// Forward advice is separate from the recovery decision. Restrict cleanup
// advice to one new listener, one profile and an already validated prefix.
async function gatewayBatch(tx,batch,text,inspectPrefix){
 const [node,pool,client,listener,...removed]=batch;
 if(!listener||node.kind!=='ltm node'||pool.kind!=='ltm pool'||
    client.kind!=='ltm profile client-ssl'||listener.kind!=='ltm virtual'||
    batch.slice(0,4).some(c=>c.action!=='create')||!removed.length||
    removed.some(c=>c.action!=='delete')||
    client.fields!=='defaults-from /Common/clientssl renegotiation disabled'||
    !listener.fields?.includes(' /Common/http2 { context clientside } ')||
    !listener.fields.includes(' '+client.object.split(' ').at(-1)+' { context clientside } '))return null;
 const ids=removed.map(c=>c.object);
 if(ids.length===1&&ids[0]===client.object&&tx.status==='FAIL'&&tx.forward_status==='FAIL'&&
    tx.change_report.decision==='BLOCK'&&!tx.rollback_gate.verified&&
    ['REMOVED_DEPENDENCY','HTTP2_CLIENT_SSL'].every(code=>tx.findings.some(f=>
     f.code===code&&f.line===4&&f.object===listener.object&&f.source==='candidate'&&f.level==='FAIL')))return 'REJECTION_RISK';
 if(![3,4].includes(ids.length)||tx.status!=='PASS'||tx.forward_status!=='PASS'||
    tx.findings.length||tx.coverage.gap_count||typeof inspectPrefix!=='function')return null;
 const whole=ids.length===4,early=ids[0]===client.object;
 const remaining=ids.filter(id=>id!==client.object);
 if(remaining.length!==3||remaining[0]!==listener.object||remaining[1]!==pool.object||remaining[2]!==node.object)return null;
 if(whole){
  if(ids[early?1:0]!==listener.object||!early&&ids[1]!==client.object||
     tx.change_report.decision!=='NO_CHANGE'||tx.changes.length||tx.rollback_gate.required!==false||
     tx.rollback_gate.status!=='NO_CHANGE')return null;
 }else if(!tx.rollback_gate.verified||tx.changes.length!==1||tx.changes[0].object!==client.object||
    tx.generated_rollback.script?.trim()!=='delete '+client.object)return null;
 const lines=text.split(/\r?\n/),source=lines.slice(0,4).join('\n');
 const prefix=await inspectPrefix(labBase,source);
 if(prefix.status!=='PASS'||await tmshForecast(prefix,labBase,source)!=='ACCEPTANCE_POSSIBLE')return null;
 if(early){
  const first=lines.slice(0,5).join('\n');
  if(await tmshForecast(await inspectPrefix(labBase,first),labBase,first)!=='REJECTION_RISK')return null;
  return 'RESTORED_ONLY';
 }
 return 'ACCEPTANCE_POSSIBLE';
}

// Only the isolated service and its final listener are covered here. Compare
// the complete profile list and the exact findings for that listener. A
// configuration forecast cannot establish traffic handling or undo safety.
function serviceProfiles(batch){
 if(![3,4].includes(batch.length)||batch.some(c=>c.action!=='create')||
    batch[0].kind!=='ltm node'||batch[1].kind!=='ltm pool'||batch.at(-1).kind!=='ltm virtual'||
    (batch.length===4&&batch[2].kind!=='ltm profile client-ssl'))return null;
 const [node,pool]=batch,listener=batch.at(-1),client=batch.length===4?batch[2]:null;
 const name=step=>step.object.slice(step.kind.length+1);
 const address=/^address ((?:[0-9]{1,3}\.){3}[0-9]{1,3})$/.exec(node.fields)?.[1];
 const service=/^destination \/Common\/((?:[0-9]{1,3}\.){3}[0-9]{1,3}):443 ip-protocol (tcp|udp) pool (\/Common\/[\w.-]+) profiles add \{ (.+?) \}( persist replace-all-with \{ \/Common\/cookie \{ default yes \} \})? source-address-translation \{ type automap \}$/.exec(listener.fields);
 const labIp=ip=>/^(?:192\.0\.2|198\.51\.100|203\.0\.113)\.(?:[1-9][0-9]?|1[0-9]{2}|2[0-4][0-9]|25[0-4])$/.test(ip);
 if(!service||!labIp(address)||!labIp(service[1])||address===service[1]||
    pool.fields!=='members add { '+name(node)+':443 }'||service[3]!==name(pool)||
    client&&client.fields!=='defaults-from /Common/clientssl renegotiation disabled')return null;
 const [,,protocol,,profiles,cookie]=service;
 const fast='/Common/fastL4 { }',udp='/Common/udp { }',http=' /Common/http { context all }',
       reuse=' /Common/oneconnect { context all }',router=' /Common/httprouter { context all }',
       server=' /Common/serverssl { context serverside }',stock=' /Common/clientssl { context clientside }',
       dedicated=client?' '+name(client)+' { context clientside }':'';
 return {listener,client,protocol,profiles,cookie,fast,udp,http,reuse,router,server,stock,dedicated};
}

function transportService(tx,batch){
 const spec=serviceProfiles(batch);
 if(!spec)return null;
 const {listener,client,protocol,profiles,cookie,fast,udp,http,reuse,router,server,stock,dedicated}=spec;
 const validate=(verdict,...codes)=>{
  const level=verdict==='REJECTION_RISK'?'FAIL':'REVIEW';
  const n=batch.length,r=tx.change_report,g=tx.rollback_gate,c=tx.coverage,gap=c.gaps[0];
  if(tx.status!==level||tx.forward_status!==level||r.decision!=='BLOCK'||r.net_changes!==n||
     r.finding_codes.ROLLBACK_REQUIRED!==1||Object.keys(r.finding_codes).length!==codes.length+1||
     tx.changes.length!==n||batch.some((step,i)=>!tx.changes.some(c=>c.object===step.object&&c.action===step.action&&c.line===i+1))||
     g.verified!==false||g.status!=='BLOCKED'||g.required!==true||g.source!=='generated'||
     r.rollback.gate.status!==g.status||r.rollback.gate.verified!==false||
     r.rollback.gate.required!==true||r.rollback.gate.source!==g.source||r.sha256.rollback!==null||
     c.gap_count!==1||c.in_scope!==n||c.clear!==n-1||gap.indexed_only!==false||
     gap.removed!==false||gap.object!==listener.object||gap.kind!==listener.kind||
     gap.line!==n||gap.source!=='candidate'||
     gap.codes.length!==codes.length||!codes.every(code=>gap.codes.includes(code))||
     tx.findings.length!==codes.length+1||tx.findings.some(f=>f.level!==level)||
     !tx.findings.some(f=>f.source==='rollback'&&f.code==='ROLLBACK_REQUIRED'&&f.line===0)||
     !codes.every(code=>r.finding_codes[code]===1&&tx.findings.some(f=>
      f.code===code&&f.source==='candidate'&&f.line===n&&f.object===listener.object)))return 'UNKNOWN';
  return verdict;
 };
 if(!client&&protocol==='tcp'&&profiles===fast+http)return validate('ACCEPTANCE_POSSIBLE','FASTL4_CONFLICT');
 if(cookie)return null;
 if(!client&&profiles===fast+reuse)return validate('REJECTION_RISK','FASTL4_HTTP_STACK');
 if(protocol==='tcp'){
  if(client&&[fast+dedicated+server,fast+reuse+dedicated+server].includes(profiles))return validate('REJECTION_RISK','FASTL4_TLS_BRIDGE');
  return null;
 }
 if(!client&&profiles===udp+reuse)return validate('REJECTION_RISK','ONECONNECT_UDP');
 if(!profiles.startsWith(udp+' '))return null;
 let tail=profiles.slice(udp.length);
 const upstream=tail.endsWith(server);
 if(upstream)tail=tail.slice(0,-server.length);
 const local=client?dedicated:stock,downstream=tail.endsWith(local);
 if(!downstream&&(client||!upstream))return null;
 if(downstream)tail=tail.slice(0,-local.length);
 if(!['',http,reuse,http+reuse,http+router].includes(tail)||!client&&downstream&&tail!==reuse&&tail!=='')return null;
 const codes=tail.startsWith(http)?['UDP_HTTP_REVIEW']:upstream?['UDP_SERVERSSL_REVIEW']:['UDP_CLIENTSSL_REVIEW'];
 if(upstream&&downstream&&!client)codes.push('UDP_CLIENTSSL_REVIEW');
 if(tail.endsWith(reuse))codes.push('HTTP_TRANSPORT_REVIEW');
 if(tail.endsWith(router))codes.push('HTTP_ROUTER_SCOPE');
 return validate('ACCEPTANCE_POSSIBLE',...codes);
}

// Check both raw prefixes locally before interpreting a replacement. No
// subset of a transaction can prove a successful commit or a working undo.
async function replacementForecast(tx,batch,text,inspectPrefix){
 if(![5,6,8].includes(batch.length))return null;
 const spec=serviceProfiles(batch.slice(0,4));
 if(!spec||spec.protocol!=='tcp'||!spec.client||spec.cookie)return null;
 const {http,fast,udp,server,dedicated,listener,profiles}=spec;
 const tcp='/Common/tcp { }',h2=' /Common/http2 { context clientside }';
 const standard=tcp+http+h2+dedicated+server;
 const plain=tcp+http+dedicated+server;
 const faults=new Map([
  [standard.replace(dedicated,dedicated.replace('clientside','serverside')),'SSL_CONTEXT'],
  [standard.replace(dedicated,''),'HTTP2_CLIENT_SSL'],
  [standard.replace(http,''),'HTTP2_HTTP_REQUIRED'],
  [standard.replace(tcp,udp),'TCP_UDP_PROFILE'],
  [standard.replace(tcp,tcp+' '+fast),'FASTL4_CONFLICT']
 ]);
 const problem=body=>{
  if(faults.has(body))return faults.get(body);
  const left=tcp+http+h2+' ',right=' { context clientside }'+server;
  if(body.startsWith(left)&&body.endsWith(right)){
   const missing=body.slice(left.length,-right.length);
   if(/^\/Common\/[A-Za-z][a-zA-Z0-9_]{0,60}$/.test(missing)&&missing.includes('_')&&
      !batch.some(c=>c.object.endsWith(' '+missing)))return 'UNRESOLVED';
  }
  return null;
 };
 const changed=step=>step?.action==='modify'&&step.object===listener.object?
  /^profiles replace-all-with \{ (.+) \}$/.exec(step.fields)?.[1]:null;
 const cleanup=batch.length===8,reset=batch.length===6;
 let fault=problem(profiles);
 if(cleanup){
  if(![3,1,0,2].every((target,i)=>batch[i+4].action==='delete'&&batch[i+4].object===batch[target].object)||
     !fault&&profiles!==standard)return null;
 }else if(reset){
  const mid=changed(batch[4]);
  if(profiles!==standard||!mid||changed(batch[5])!==standard)return null;
  fault=problem(mid);
  if(!fault&&mid!==plain)return null;
 }else if(fault?changed(batch[4])!==standard:profiles!==standard||changed(batch[4])!==plain)return null;
 const checks=reset?[[4,null],[5,fault]]:[[4,fault]];
 return checkedReplacements(tx,batch,text,inspectPrefix,4,checks,cleanup);
}

// The braces on HTTP matter independently of the TCP context. A later
// pool assignment does not replace any of the listener profiles.
async function bridgeEdits(tx,batch,text,inspectPrefix){
 if(![4,5,7].includes(batch.length))return null;
 const spec=serviceProfiles(batch.slice(0,3));
 if(!spec||spec.protocol!=='tcp'||spec.cookie)return null;
 const {listener,profiles,stock,server}=spec;
 const body=(tcp,http)=>'/Common/tcp'+tcp+' /Common/http'+http+stock+server;
 const all=' { context all }',empty=' { }',good=body(all,all);
 const safe=new Set([body(empty,empty),body('',all),body('',empty)]);
 const bare=new Set([all,empty,''].map(tcp=>body(tcp,'')));
 const replace=s=>s?.action==='modify'&&s.object===listener.object?
  /^profiles replace-all-with \{ (.+) \}$/.exec(s.fields)?.[1]:null;
 const fault='TLS_TRANSPORT_CONTEXT',changed=replace(batch[3]);
 const initial=bare.has(profiles),invalid=bare.has(changed);
 const last=batch.at(-1);
 if(last.action==='modify'&&last.object===listener.object&&last.fields==='pool '+batch[1].object.slice(9)){
  if(batch.length===5&&profiles===good&&[good,body(empty,all),body('',all)].includes(changed))
   return checkedReplacements(tx,batch,text,inspectPrefix,3,[[3,null],[4,null]],false);
  if(!(batch.length===4&&profiles===body(all,'')||batch.length===5&&profiles===good&&invalid))return null;
  return profileFault(tx,listener,batch.length-1,fault)?'REJECTION_RISK':'UNKNOWN';
 }
 if(batch.length===4){
  if(!initial||changed!==good)return null;
  return checkedReplacements(tx,batch,text,inspectPrefix,3,[[3,fault]],false);
 }
 if(profiles!==good||!invalid&&!safe.has(changed))return null;
 const cleanup=batch.length===7;
 if(cleanup){
  if(!invalid||![2,1,0].every((i,j)=>batch[j+4].action==='delete'&&batch[j+4].object===batch[i].object))return null;
 }else if(replace(last)!==good)return null;
 return checkedReplacements(tx,batch,text,inspectPrefix,3,[[3,null],[4,invalid?fault:null]],cleanup);
}

function profileFault(tx,listener,line,fault){
 const codes=fault==='UNRESOLVED'?[fault,'HTTP2_CLIENT_SSL']:[fault];
 return tx.status==='FAIL'&&tx.forward_status==='FAIL'&&
   tx.change_report.decision==='BLOCK'&&unverifiedService(tx,true)&&
   tx.findings.length===codes.length+1&&tx.findings.every(f=>f.level==='FAIL')&&
   tx.findings.some(f=>f.code==='ROLLBACK_REQUIRED'&&f.source==='rollback')&&
   codes.every(code=>tx.findings.some(f=>f.source==='candidate'&&
     f.object===listener.object&&f.code===code&&f.line===line));
}

function unverifiedService(tx,changed){
 return tx.change_report.sha256.rollback===null&&
  [tx.rollback_gate,tx.change_report.rollback.gate].every(gate=>gate.verified===false&&
   gate.required===changed&&gate.status===(changed?'BLOCKED':'NO_CHANGE')&&
   gate.source===(changed?'generated':'none'));
}

async function checkedReplacements(tx,batch,text,inspectPrefix,created,checks,cleanup){
 if(typeof inspectPrefix!=='function')return 'UNKNOWN';
 const lines=text.split('\n'),listener=batch[created-1];
 for(const [count,fault] of checks){
  const prefix=lines.slice(0,count).join('\n').replace(/\r$/,'');
  const before=await inspectPrefix(labBase,prefix);
  if(!await boundBatch(before,labBase,prefix)||before.staged_count!==count||
     before.coverage.indexed_only!==0||!before.steps.every((s,i)=>s.line===i+1&&s.step===i+1&&
       s.status==='STAGED'&&s.object===batch[i].object&&s.action===batch[i].action))return 'UNKNOWN';
  if(!fault){
   if(before.status!=='PASS'||before.forward_status!=='PASS'||before.findings.length||
      !before.rollback_gate.verified||before.change_report.sha256.rollback===null)return 'UNKNOWN';
  }else{
   const issueLine=fault==='TCP_UDP_PROFILE'?4:count;
   if(!profileFault(before,listener,issueLine,fault))return 'UNKNOWN';
  }
 }
 // This is a forecast for the complete submission only. A reset still
 // creates the original objects. Only full cleanup leaves no service.
 if(tx.status!=='PASS'||tx.forward_status!=='PASS'||tx.finding_count||tx.coverage.gap_count)return 'UNKNOWN';
 if(cleanup){
  if(tx.changes.length||tx.change_report.net_changes!==0||
     tx.change_report.decision!=='NO_CHANGE'||!unverifiedService(tx,false))return 'UNKNOWN';
  return checks.some(([,fault])=>fault)?'CLEANUP_ONLY':'ACCEPTANCE_POSSIBLE';
 }
 if(!tx.rollback_gate.verified||tx.change_report.sha256.rollback===null||tx.changes.length!==created)return 'UNKNOWN';
 return 'ACCEPTANCE_POSSIBLE';
}

function httpProfileRisk(tx,batch){
 const last=batch.at(-1);
 if(batch.some(b=>b.action!=='create')||last?.kind!=='ltm virtual'||
    !last.fields?.includes(' /Common/http2 { context ')||tx.status!=='REVIEW'||
    tx.forward_status!=='REVIEW'||tx.change_report.decision!=='BLOCK'||tx.rollback_gate.verified!==false)return null;
 const candidate=tx.findings.filter(f=>f.source==='candidate');
 if(!candidate.length||candidate.some(f=>f.line!==batch.length||f.level!=='REVIEW'||f.object!==last.object)||
    tx.findings.some(f=>f.source!=='candidate'&&!(f.source==='rollback'&&f.code==='ROLLBACK_REQUIRED')))return null;
 const codes=candidate.map(f=>f.code);
 if(codes.length===1&&codes[0]==='FASTL4_CONFLICT'&&last.fields.includes(' /Common/fastL4 { '))return 'REJECTION_RISK';
 if(codes.includes('HTTP2_TLS_COMPATIBILITY')&&codes.every(c=>['TLS_TRANSPORT_CONTEXT','HTTP2_TLS_COMPATIBILITY'].includes(c)))
  return 'REJECTION_RISK';
 if(codes.length===1&&codes[0]==='VERSION_SNI_GATEWAY'&&last.fields.includes(' serverssl-use-sni enabled ')&&
    batch.length===4&&batch[2].kind==='ltm profile client-ssl'&&
    batch[2].fields==='defaults-from /Common/clientssl renegotiation disabled'&&
    last.fields.includes(' '+batch[2].object.split(' ').at(-1)+' { context clientside } ')&&
    last.fields.includes(' /Common/serverssl { context serverside } '))return 'ACCEPTANCE_POSSIBLE';
 return null;
}

async function profileBatch(tx,batch,text,inspectPrefix){
 if(batch.length<6||batch.length>12||
    batch.slice(0,6).some(c=>c.action!=='create')||
    batch.slice(6).some(c=>c.action!=='delete'))return null;
 const [node,pool,parent,a,b,listener,...deletes]=batch;
 const side=parent.kind==='ltm profile client-ssl'?'client':parent.kind==='ltm profile server-ssl'?'server':null;
 if(!side||node.kind!=='ltm node'||pool.kind!=='ltm pool'||listener.kind!=='ltm virtual'||
    a.kind!==parent.kind||b.kind!==parent.kind)return null;
 const stock='/Common/'+side+'ssl',name=cmd=>cmd.object.slice(cmd.kind.length+1);
 if(!parent.fields?.startsWith('defaults-from '+stock+' sni-default ')||
    ![a,b].every(c=>c.fields?.startsWith('defaults-from '+name(parent)+' server-name ')&&
     listener.fields?.includes(' '+name(c)+' { context '+side+'side } ')))return null;
 const candidate=tx.findings.filter(f=>f.source==='candidate');
 if(tx.findings.some(f=>f.source!=='candidate'&&!(f.source==='rollback'&&f.code==='ROLLBACK_REQUIRED')))return null;
 if(!deletes.length){
  if(candidate.length!==1||tx.change_report.decision!=='BLOCK'||tx.rollback_gate.verified!==false)return null;
  const [f]=candidate;
  const owner=batch[f.line-1];
  if(!owner||owner.object!==f.object)return null;
  if(tx.status==='FAIL'&&tx.forward_status==='FAIL'&&f.level==='FAIL'&&
     ['SNI_DUPLICATE_NAME','SNI_MULTIPLE_DEFAULTS','SNI_MISSING_DEFAULT','SNI_SERVER_MISSING_DEFAULT',
      'SNI_REQUIRE_DEFAULT','SNI_NAME_REQUIRED','SNI_NAME_SYNTAX'].includes(f.code))return 'REJECTION_RISK';
  if(side==='server'&&owner===listener&&f.code==='SNI_DUPLICATE_NAME'&&f.level==='REVIEW'&&
     tx.status==='REVIEW'&&tx.forward_status==='REVIEW')return 'ACCEPTANCE_POSSIBLE';
  return null;
 }
 const removed=new Set(deletes.map(c=>c.object));
 if(removed.size!==deletes.length||!deletes.every(d=>batch.slice(0,6).some(c=>c.object===d.object)))return null;
 if(tx.status==='FAIL'&&tx.forward_status==='FAIL'&&tx.rollback_gate.verified===false&&
    tx.change_report.decision==='BLOCK'&&candidate.some(f=>f.code==='REMOVED_DEPENDENCY'&&f.level==='FAIL')&&
    candidate.every(f=>{
     const owner=batch[f.line-1];
     if(!owner||f.object!==owner.object||removed.has(owner.object))return false;
     if(f.code==='SSL_INHERITANCE')return owner===listener&&removed.has(parent.object);
     return f.code==='REMOVED_DEPENDENCY'&&((owner===a||owner===b)&&removed.has(parent.object)||
      owner===listener&&(removed.has(a.object)||removed.has(b.object)));
    }))return 'REJECTION_RISK';
 if(candidate.length||typeof inspectPrefix!=='function'||tx.forward_status!=='PASS'||
    !['PASS','FAIL'].includes(tx.status))return null;
 const complete=removed.size===6;
 const leftParent=removed.size===5&&!removed.has(parent.object);
 if(!complete&&!leftParent)return null;
 if(complete&&(tx.status!=='PASS'||tx.change_report.decision!=='NO_CHANGE'||tx.changes.length||
    tx.findings.length||tx.coverage.gap_count||tx.rollback_gate.required!==false||tx.rollback_gate.status!=='NO_CHANGE'))return null;
 if(leftParent&&(tx.changes.length!==1||tx.changes[0].object!==parent.object||
    tx.changes[0].action!=='create'))return null;
 const lines=text.split('\n');
 const prefix=lines.slice(0,6).join('\n').replace(/\r$/,'');
 const forward=await inspectPrefix(labBase,prefix);
 if(forward.status!=='PASS'||await tmshForecast(forward,labBase,prefix)!=='ACCEPTANCE_POSSIBLE')return null;
 const early=deletes[0].object===parent.object;
 const rest=early?deletes.slice(1):deletes;
 if(rest[0].object!==listener.object||deletes.findIndex(d=>d.object===pool.object)>deletes.findIndex(d=>d.object===node.object))return null;
 if(early){
  const first=lines.slice(0,7).join('\n').replace(/\r$/,'');
  const one=await inspectPrefix(labBase,first);
  if(await tmshForecast(one,labBase,first)!=='REJECTION_RISK')return null;
  return 'RESTORED_ONLY';
 }
 if(complete&&[a,b].some(c=>deletes.findIndex(d=>d.object===c.object)>deletes.findIndex(d=>d.object===parent.object)))return null;
 return 'ACCEPTANCE_POSSIBLE';
}

function stockSides(batch){
 const service=batch.length===3&&serviceProfiles(batch);
 if(!service||service.protocol!=='tcp')return false;
 const explicit='/Common/tcp { context all }'+service.http+' /Common/';
 if(!service.profiles.startsWith(explicit))return false;
 const sides=service.profiles.slice(explicit.length).split(' /Common/');
 return sides.length<=2&&sides.every(entry=>
  /^(?:client|server)ssl(?: \{ (?:context (?:clientside|serverside|all) )?\})?$/.test(entry));
}

// Bind a rejection to the command that wrote the profile list. A later pool
// edit can preserve that finding, but another profile replacement cannot.
function contextBound(tx,batch){
 const failures=tx.findings.filter(f=>f.source==='candidate'&&f.level==='FAIL');
 // The stock SSL trial varied only one or two side settings. A reversed
 // pair can report two SSL_CONTEXT findings for the same virtual server.
 const sides=failures.some(f=>f.code==='SSL_CONTEXT')&&stockSides(batch);
 const code=sides?'SSL_CONTEXT':'TLS_TRANSPORT_CONTEXT';
 const contexts=failures.filter(f=>f.code===code);
 if(!contexts.length)return true;
 if((sides?contexts.length>2:new Set(contexts.map(f=>f.object)).size!==contexts.length)||
    tx.status!=='FAIL'||tx.forward_status!=='FAIL'||tx.change_report.decision!=='BLOCK'||
    !unverifiedService(tx,true)||tx.change_report.finding_codes[code]!==contexts.length)return false;
 const conflict=sides?
  /\/Common\/(?:clientssl +(?:\/Common\/serverssl +)?\{ *context +serverside|serverssl +(?:\/Common\/clientssl +)?\{ *context +clientside) *\}/:
  /\/Common\/(?:tcp|http) +\/Common\/(?:clientssl +\{ *context +clientside|serverssl +\{ *context +serverside) *\}/;
 return contexts.every(({line,object,f5_reference:ref})=>{
  const step=batch[line-1];
  if(!Number.isInteger(line)||step?.kind!=='ltm virtual'||step.object!==object||!step.fields||
     !/(?:^| )profiles +(?:add|replace-all-with) +\{/.test(step.fields)||
     !conflict.test(step.fields)||
     batch.slice(line).some(c=>c.object===object&&/(?:^| )profiles /.test(c.fields))||
     ref?.mode!=='transaction'||ref.target!==tx.target_version||ref.build!=='0.0.25'||
     ref.message_id!=='01070734')return false;
  return tx.coverage.gaps.some(g=>g.line===line&&g.source==='candidate'&&
   g.object===object&&g.kind===step.kind&&g.indexed_only===false&&g.removed===false&&
   g.fields_on_line.includes('profiles')&&g.codes.includes(code));
 });
}

// Both prefix and complete reports must match the received bytes and strict
// settings. A supplied undo cannot establish a generated recovery plan.
async function boundBatch(tx,base,text){
  const r=tx.change_report,c=tx.coverage,batch=commands(text);
  if(typeof base!=='string'||!base.trim()||!batch||
    tx.mode!=='transaction'||tx.strict!==true||tx.native_verified!==false||tx.error||
    tx.target_version!=='17.5.1.6'||tx.cancelled!==false||tx.applied!==false||
    tx.steps.length!==batch.length||tx.network_objects!==0||
    r.schema!=='bigip-offline/change-review-v1'||r.target!==tx.target_version||
    !['BLOCK','NO_CHANGE','REVIEW','READY_FOR_REVIEW'].includes(r.decision)||
    r.mode!==tx.mode||r.strict!==true||r.forward_status!==tx.forward_status||r.status!==tx.status||
    tx.finding_count!==tx.findings.length||r.finding_count!==tx.finding_count||
    c.scope!=='change_and_dependencies'||c.truncated!==false||
    c.gap_count!==c.gaps.length||c.gap_count!==r.coverage_gaps||!contextBound(tx,batch)||
    r.sha256.network!==null||(r.sha256.rollback!==null&&!await boundRecovery(tx,base,text))||
    r.sha256.proposal!==await sha(text)||r.sha256.baseline!==await sha(base))return null;
  return batch;
}

export async function tmshForecast(tx,base,text,inspectPrefix){
 try{
  const batch=await boundBatch(tx,base,text);
  if(!batch)return 'UNKNOWN';
  const r=tx.change_report,c=tx.coverage;
  const matches=(s,i)=>s.step===i+1&&s.line===i+1&&s.object===batch[i].object&&s.action===batch[i].action;
  if(batch.some(c=>c.kind.startsWith('security firewall ')||c.kind==='ltm virtual'&&/(?:^| )fw-(?:enforced|staged)-policy /.test(c.fields))){
   if(base!==labBase||!tmshDraft(text))return 'UNKNOWN';
   return forecastAcl(tx,batch,matches);
  }
  if(c.indexed_only!==0)return 'UNKNOWN';
  if(batch.some(c=>c.kind==='ltm persistence cookie')&&
     (base!==labBase||!cookieService(batch)||batch.length>1&&!tmshDraft(text)))return 'UNKNOWN';
  const ci=batch.findIndex(c=>c.kind==='ltm persistence cookie');
  if(ci>=0&&tx.status==='FAIL'&&tx.forward_status==='FAIL'&&r.decision==='BLOCK'&&
     tx.rollback_gate.verified===false&&tx.staged_count===ci&&
     /^defaults-from \/Common\/cookie method (insert|rewrite|passive) cookie-name [a-zA-Z][a-zA-Z0-9_-]{0,62} mirror enabled$/.test(batch[ci].fields)&&
     tx.findings.length===2&&tx.findings.every((f,j)=>f.level==='FAIL'&&f.source==='candidate'&&
      f.code===(j?'TRANSACTION':'COOKIE_MIRROR')&&f.object===batch[ci].object&&f.line===ci+1)&&
     tx.steps.every((step,i)=>i<=ci?matches(step,i)&&step.status===(i===ci?'FAILED':'STAGED'):
      step.step===i+1&&step.line===i+1&&step.status==='SKIPPED'&&step.object===''&&step.action==='command'))return 'REJECTION_RISK';
  // MCPD validates an explicitly written member ratio even if the
  // transaction later overwrites it. Validate the entire stopped trace.
  if(tx.status==='FAIL'&&tx.forward_status==='FAIL'&&r.decision==='BLOCK'&&
    tx.rollback_gate?.verified===false&&tx.findings.some(f=>{
     const i=f.line-1,s=tx.steps[i],cmd=batch[i];
     return f.source==='candidate'&&f.level==='FAIL'&&f.code==='MEMBER_RATIO'&&
      cmd?.kind==='ltm pool'&&s?.status==='FAILED'&&s.object===f.object&&matches(s,i)&&
      cmd.fields?.startsWith('members modify { ')&&cmd.fields.includes(' ratio 0 ')&&
      i<batch.length-1&&tx.staged_count===i&&tx.steps.every((step,j)=>
       j<i?step.status==='STAGED'&&matches(step,j):j===i||
       step.status==='SKIPPED'&&step.action==='command'&&step.object===''&&step.line===j+1&&step.step===j+1);
    }))return 'REJECTION_RISK';
  if(base===labBase&&tmshDraft(text)&&(affinityRisk(tx,batch,matches)||addressRisk(tx,batch,matches)))return 'REJECTION_RISK';
  // A required non-default profile is invalid at staging, including
  // a parent which later commands would otherwise have overridden.
  if(base===labBase&&tmshDraft(text)&&tx.status==='FAIL'&&tx.forward_status==='FAIL'&&
     r.decision==='BLOCK'&&tx.rollback_gate.verified===false&&tx.findings.length===2&&
     tx.findings.some(f=>f.code==='TRANSACTION')&&tx.findings.some(f=>f.code==='SNI_REQUIRE_DEFAULT')){
   const i=tx.staged_count,step=batch[i];
   if(step?.action==='create'&&['ltm profile client-ssl','ltm profile server-ssl'].includes(step.kind)&&
      step.fields?.includes(' sni-default false sni-require true')&&
      tx.findings.every(f=>f.source==='candidate'&&f.level==='FAIL'&&f.line===i+1&&f.object===step.object)&&
      tx.steps.every((s,j)=>j<=i?matches(s,j)&&s.status===(j===i?'FAILED':'STAGED'):
       s.action==='command'&&s.status==='SKIPPED'&&s.object===''&&s.line===j+1&&s.step===j+1))return 'REJECTION_RISK';
  }
  const end=batch.length-1,last=batch[end];
  if(last?.kind==='ltm virtual'&&last.fields?.includes(' http-mrf-routing ')&&
     batch.every(b=>b.action==='create')&&tx.staged_count===end&&tx.status==='FAIL'&&tx.forward_status==='FAIL'&&
     tx.rollback_gate.verified===false&&r.decision==='BLOCK'&&tx.findings.length===2&&
     ['HTTP_MRF_ROUTING','TRANSACTION'].every(code=>tx.findings.some(f=>f.code===code&&
      f.level==='FAIL'&&f.source==='candidate'&&f.line===end+1&&f.object===last.object))&&
     tx.steps.every((step,i)=>matches(step,i)&&step.status===(i===end?'FAILED':'STAGED')))return 'REJECTION_RISK';
  const availability=availabilityFailure(tx,batch,base,matches);
  if(availability)return availability;
  const priority=await priorityForecast(tx,batch,base,text,inspectPrefix,matches);
  if(priority)return priority;
  const translation=await translationEdit(tx,batch,base,text,inspectPrefix,matches);
  if(translation)return translation;
  if(serviceEditRisk(tx,batch,matches,base===labBase&&tmshDraft(text)))return 'REJECTION_RISK';
  // A reserved VLAN name fails while staging. Subsequent steps are skipped.
  if(tx.status==='FAIL'&&tx.forward_status==='FAIL'&&tx.findings.some(f=>{
   const i=f.line-1,s=tx.steps[i];
   return f.code==='TRANSACTION'&&f.source==='candidate'&&f.level==='FAIL'&&
    f.object==='net vlan /Common/vlan'&&f.message.startsWith('MCPD 01070088 ')&&
    s?.status==='FAILED'&&s.action==='create'&&s.object===f.object&&matches(s,i)&&
    tx.staged_count===i&&tx.steps.every((step,j)=>j<i?step.status==='STAGED'&&matches(step,j):j===i||step.status==='SKIPPED');
  }))return 'REJECTION_RISK';
  if(tx.staged_count!==batch.length||!tx.steps.every((s,i)=>s.status==='STAGED'&&matches(s,i)))return 'UNKNOWN';
  if(base===labBase&&tmshDraft(text)&&batch[2]?.kind?.endsWith('-ssl')){
   const replacement=await replacementForecast(tx,batch,text,inspectPrefix);
   if(replacement)return replacement;
   const result=await gatewayBatch(tx,batch,text,inspectPrefix);
   if(result)return result;
   const tls=await profileBatch(tx,batch,text,inspectPrefix);
   if(tls)return tls;
  }
  if(base===labBase&&tmshDraft(text)){
   const bridge=await bridgeEdits(tx,batch,text,inspectPrefix);
   if(bridge)return bridge;
   const transport=transportService(tx,batch);
   if(transport)return transport;
   const gateway=httpProfileRisk(tx,batch);
   if(gateway)return gateway;
  }
  if(base===labBase&&tmshDraft(text)&&crossFamilyPriority(tx,batch))return 'ACCEPTANCE_POSSIBLE';
  if(await restoredEdit(tx,batch,base,text,inspectPrefix)||
     await correctedService(tx,batch,base,text,inspectPrefix))return 'RESTORED_ONLY';
  // Final candidate failures only. A rejected intermediate state does not
  // predict the outcome of a batch that later modifies or removes it.
  if(tx.forward_status==='FAIL'&&tx.status==='FAIL'&&r.decision==='BLOCK'&&
    tx.rollback_gate?.verified===false&&batch.every(b=>b.action==='create')&&tx.findings.some(f=>
     f.level==='FAIL'&&f.source==='candidate'&&batch.some(b=>
      b.object===f.object&&protocolFailures.get(b.kind)?.has(f.code))))return 'REJECTION_RISK';
  if(['FAIL','REVIEW'].includes(tx.forward_status)&&tx.findings.some(f=>rejectedPair(batch,f)))return 'REJECTION_RISK';
  // A final empty diff alone cannot establish that MCPD lets this batch through.
  if(timedMonitorCleanup(text))return 'UNKNOWN';
  if(base===labBase&&removedLink(tx,batch))return 'REJECTION_RISK';
  if(base===labBase&&tmshDraft(text)&&(unresolvedDraft(tx,batch)||serviceDependencyRisk(tx,batch)))return 'REJECTION_RISK';
  if(!['PASS','REVIEW'].includes(tx.forward_status)||tx.status!==tx.forward_status)return 'UNKNOWN';
  const warning=f=>f.level==='REVIEW'&&f.source==='candidate'&&risks.has(f.code);
  if(!tx.findings.every(f=>warning(f)||(f.source==='rollback'&&f.level==='REVIEW'&&f.code==='ROLLBACK_REQUIRED'))||
    !c.gaps.every(g=>g.indexed_only===false&&g.codes.length&&g.codes.every(code=>
     tx.findings.some(f=>warning(f)&&f.code===code&&f.object===g.object))))return 'UNKNOWN';
  if(tx.forward_status==='REVIEW'&&!tx.findings.some(warning))return 'UNKNOWN';
  if(tx.forward_status==='PASS'&&(tx.finding_count||c.gap_count||c.clear!==c.in_scope||
    (r.sha256.rollback===null&&(r.decision!=='NO_CHANGE'||r.net_changes!==0||tx.changes.length))))return 'UNKNOWN';
  if(!transientReferencesKnown(batch)&&!(typeof inspectPrefix==='function'&&priorMembersKnown(tx,batch,base))){
   if(r.decision==='NO_CHANGE'&&tx.status==='PASS'&&await canceledDependency(batch,base,text,inspectPrefix))
    return 'CLEANUP_ONLY';
   return 'UNKNOWN';
  }
  if(inspectPrefix===undefined&&base===labBase&&batch.length===6&&batch[3].fields?.includes(' last-hop-pool ')&&
    batch[4].kind==='ltm pool'&&batch[4].action==='delete'&&batch[5].action==='delete')return 'UNKNOWN';
  if(inspectPrefix!==undefined&&!await checkPrefixes(batch,base,text,inspectPrefix,r.decision==='NO_CHANGE'&&tx.status==='PASS'&&tmshDraft(text)))return 'UNKNOWN';
  // A zero timeout is a separate case. Both VEs accepted the archived
  // HTTPS service with interval 5 timeout 0. Keep its strict review.
  if(batch.every(c=>c.action==='create')&&tx.findings.some(f=>warning(f)&&f.code==='MONITOR_TIMING')&&
     (timedService(batch)||batch.some(c=>c.kind==='ltm monitor https'&&/ timeout [1-9]\d*(?: |$)/.test(c.fields))&&
       batch.some(c=>c.kind==='ltm virtual')))
   return 'WARNING_RISK';
  return 'ACCEPTANCE_POSSIBLE';
 }catch{return 'UNKNOWN'}
}
export {tmshForecast as ltmForecast};

// The lab inventories do not establish AFM provisioning. The two shells
// disagreed on address-list creation, and neither staged rule-lists or
// policy attachments. Report risk without inferring an MCPD verdict.
function forecastAcl(tx,batch,matches){
 const unknown='UNKNOWN',risk='REJECTION_RISK';
 if(tx.status!==tx.forward_status||!['REVIEW','FAIL'].includes(tx.status)||
   tx.rollback_gate?.verified!==false)return unknown;
 const candidate=(c,code)=>tx.findings.some(f=>f.source==='candidate'&&
   f.code===code&&f.object===c.object);
 const staged=(s,i)=>s.status==='STAGED'&&matches(s,i);
 const failed=tx.steps.findIndex(s=>s.status==='FAILED');
 if(failed!==-1){
  const c=batch[failed];
  if(tx.status!=='FAIL'||tx.staged_count!==failed||
    !tx.steps.every((s,i)=>i<failed?staged(s,i):i===failed?matches(s,i):s.status==='SKIPPED')||
    !candidate(c,'TRANSACTION'))return unknown;
  if(c.kind==='security firewall rule-list'&&candidate(c,'AFM_ADDRESS_REFERENCE')||
     c.kind==='security firewall policy'&&candidate(c,'AFM_RULE_REFERENCE')||
     c.action==='delete'&&candidate(c,'AFM_DELETE_ORDER'))return risk;
  return unknown;
 }
 if(tx.status!=='REVIEW'||tx.staged_count!==batch.length||!tx.steps.every(staged))return unknown;
 const allowed=['AFM_PROVISIONING','OPAQUE','UNDO_STRUCTURE_ONLY',
  'AFM_ATTACHMENT_REVIEW','AFM_POLICY_REFERENCE'];
 if(!tx.findings.every(f=>f.level==='REVIEW'&&(f.source==='rollback'?
   f.code==='ROLLBACK_REQUIRED':f.source==='candidate'&&allowed.includes(f.code)&&
   batch.some(c=>c.object===f.object&&c.action==='create'))))return unknown;
 for(const c of batch){
  if(c.action!=='create')continue;
  if(c.kind==='ltm virtual'&&candidate(c,'AFM_POLICY_REFERENCE')&&
     /(?:^| )fw-(?:enforced|staged)-policy \/Common\/[\w-]+$/.test(c.fields))return risk;
  if(['security firewall policy','security firewall rule-list'].includes(c.kind)&&
     candidate(c,'AFM_PROVISIONING'))return risk;
 }
 return unknown;
}
