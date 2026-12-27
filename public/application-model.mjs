// The local inventory is a projection of selected fields, never an executable
// parser. The verification engine always gets the unmodified configuration.
import {compileStep,gitSettings,rollout,ruleBatch} from './change-wizard.mjs';
import {boundRecovery,combinedConstraint} from './rollback-evidence.mjs';

export const emptyBase='#TMSH-VERSION: 17.5.1.6\nsys global-settings { hostname offline.invalid }\n';
export const sampleConfig=emptyBase+
'ltm node /Common/shop-a { address 192.0.2.31 }\n'+
'ltm node /Common/shop-b { address 192.0.2.32 }\n'+
'ltm pool /Common/shop-pool { members { /Common/shop-a:80 { address 192.0.2.31 } /Common/shop-b:80 { address 192.0.2.32 } } monitor /Common/tcp }\n'+
'ltm virtual /Common/shop-vs { destination /Common/192.0.2.10:80 ip-protocol tcp pool /Common/shop-pool profiles { /Common/tcp { } } }\n';
const ensure=(v,msg)=>{if(!v)throw Error(msg)};
const validPath=s=>typeof s==='string'&&s.length<=150&&/^\/[\w-][\w.-]*(?:\/[\w-][\w.-]*)+$/.test(s);
const address=s=>typeof s==='string'&&s.split('.').length===4&&s.split('.').every(n=>/^(0|[1-9]\d{0,2})$/.test(n)&&+n<256)&&
 +s.split('.')[0]>0&&+s.split('.')[0]<224&&+s.split('.')[0]!==127;
const port=s=>/^[1-9]\d{0,4}$/.test(s)&&+s<=65535;
const services={http:'80',https:'443'};
function endpoint(s){
 const m=/^(.*):([\w-]+)$/.exec(s||'');
 if(!m)return {};
 return {host:m[1],port:Object.hasOwn(services,m[2])?services[m[2]]:m[2]};
}
function readBlocks(text){
 // Consume comments, quoted strings and braced subtrees before inspecting
 // fields. Reject ambiguous input instead of guessing at nested references.
 const root=[],stack=[root];
 let count=0;
 for(let i=0;i<text.length;){
  const c=text[i];
  if(/\s/.test(c)){i++;continue}
  if(c==='#'){const end=text.indexOf('\n',i);i=end<0?text.length:end+1;continue}
  ensure(++count<=800000&&stack.length<80,'Choose a smaller configuration excerpt.');
  const here=stack.at(-1);
  if(c==='{'){const block=[];here.push(block);stack.push(block);i++;continue}
  if(c==='}'){ensure(stack.length>1,'Unexpected closing brace.');stack.pop();i++;continue}
  if(c==='"'){
   const start=++i;
   while(i<text.length&&text[i]!=='"'){if(text[i]==='\\')i++;i++}
   ensure(i<text.length,'Unclosed quoted string.');
   here.push(text.slice(start,i++));continue;
  }
  const start=i++;
  while(i<text.length&&!/[\s{}"]/.test(text[i]))i++;
  here.push(text.slice(start,i));
 }
 ensure(stack.length===1,'Unclosed configuration block.');
 const result=new Map();
 let header=[];
 for(const token of root){
  if(typeof token==='string'){header.push(token);continue}
  const object=header.pop(),kind=header.join(' ');header=[];
  if(!validPath(object))continue;
  if(!result.has(kind))result.set(kind,new Map());
  const table=result.get(kind);
  ensure(!table.has(object),'Duplicate object in configuration. Resolve duplicate definitions first.');
  table.set(object,token);
 }
 return result;
}
function prop(row,key){
 if(!row)return;
 for(let i=0;i<row.length;i+=2)if(row[i]===key)return row[i+1];
 // Some BIG-IP fields can be flags. A named block always has its own value.
 const i=row.indexOf(key);
 if(i>=0&&Array.isArray(row[i+1]))return row[i+1];
}
function references(row,key){
 const list=prop(row,key);
 return Array.isArray(list)?list.filter(validPath).sort():[];
}
export function inventory(text){
 const objects=readBlocks(text);
 const apps=[],pools=objects.get('ltm pool')||new Map();
 for(const [name,row] of objects.get('ltm virtual')||[]){
  const dest=prop(row,'destination'),{host,port:listener}=endpoint(typeof dest==='string'?dest:'');
  const vip=host?.split('/').at(-1);
  const ref=prop(row,'pool'),pool=validPath(ref)?ref:'',definition=pools.get(pool);
  const list=prop(definition,'members'),members=[];
  if(Array.isArray(list))for(let i=0;i<list.length;i++){
   if(typeof list[i]!=='string')continue;
   const {host:node,port:p}=endpoint(list[i]);
   if(!validPath(node)||!port(p))continue;
   const entry=Array.isArray(list[i+1])?list[i+1]:[];
   const ip=prop(entry,'address')||prop(objects.get('ltm node')?.get(node),'address')||node.split('/').at(-1);
   members.push({node,port:p,address:address(ip)?ip:''});
  }
  members.sort((a,b)=>(a.node+':'+a.port).localeCompare(b.node+':'+b.port));
  const profiles=references(row,'profiles'),policies=references(row,'policies');
  const tls=profiles.filter(p=>p==='/Common/clientssl'||objects.get('ltm profile client-ssl')?.has(p));
  const access=profiles.filter(p=>objects.get('apm profile access')?.has(p));
  const monitor=prop(definition,'monitor');
  const protocol=prop(row,'ip-protocol');
  const editable=!!(definition&&address(vip)&&port(listener)&&protocol==='tcp'&&Array.isArray(list)&&members.length&&members.every(m=>m.address)&&list.length===2*members.length);
  apps.push({name,vip:address(vip)?vip:'',port:port(listener)?listener:'',pool,members,profiles,tls,access,policies,
   rules:references(row,'rules'),monitor:validPath(monitor)?monitor:'',editable});
 }
 const users=new Map();
 for(const a of apps)users.set(a.pool,(users.get(a.pool)||0)+1);
 return apps.map(a=>({...a,shared:a.pool?users.get(a.pool):0})).sort((a,b)=>a.name.localeCompare(b.name));
}
export function compareApps(before,after){
 const a=new Map(before.map(x=>[x.name,x])),b=new Map(after.map(x=>[x.name,x]));
 return [...new Set([...a.keys(),...b.keys()])].sort().flatMap(name=>{
  const old=a.get(name),next=b.get(name);
  if(!old||!next)return [{name,status:old?'Removed':'Added',fields:[],old,next}];
  const fields=['vip','port','pool','members','monitor','profiles','policies','rules','tls','access'].filter(k=>JSON.stringify(old[k])!==JSON.stringify(next[k]));
  return fields.length?[{name,status:'Changed',fields,old,next}]:[];
 });
}
export function draft(app=null){
 return {app,name:app?app.name.split('/').at(-1):'',owner:'',environment:'Development',visibility:'Internal',
  kind:app?'TCP':'HTTP',hostname:'',vip:app?.vip||'',port:app?.port||'80',members:[{address:'',port:app?.members[0]?.port||'80'}],
  source:'192.0.2.100',sourcePort:'',method:'Route only',uri:'/',healthPath:'',monitor:'tcp',balance:'round-robin',tls:false,profile:'/Common/clientssl',
  waf:false,access:false,firewall:false,dos:false,wafName:'',accessName:'',firewallName:'',dosName:'',
  strategy:'Offline simulation',targets:'',useGit:false,provider:'GitHub',url:'',branch:'main',directory:'plans',
  approval:'One reviewer',authentication:'Credential helper'};
}
export const options=[['waf','WAF policy','ASM / Advanced WAF'],['access','Access policy','APM'],['firewall','Firewall policy','AFM'],['dos','DoS protection','DoS']];
function need(condition,step,field,message){
 if(!condition)throw Object.assign(Error(message),{step,field});
}
export function applicationPlan(d,through=4){
 need(/^[A-Za-z0-9_][\w.-]{0,95}$/.test(d.name),0,'name','Enter an application name using letters, digits, dots, underscores or hyphens.');
 need(!d.hostname||d.hostname.length<=253&&d.hostname.split('.').every(p=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(p)),0,'hostname','Enter a DNS hostname without a scheme, path or port.');
 if(through===0)return;
 const existing=d.app;
 if(existing)need(existing.editable&&validPath(existing.pool)&&validPath(existing.name)&&d.vip===existing.vip&&d.port===existing.port,1,'vip','Use an imported TCP virtual server with a resolved pool and IPv4 members.');
 need(address(d.vip),1,'vip','Enter a unicast virtual server IPv4 address.');
 need(port(d.port),1,'port','Choose a listening port from 1 to 65535.');
 need(address(d.source),1,'source','Enter a unicast IPv4 address for the test client.');
 need(!d.sourcePort||port(d.sourcePort),1,'sourcePort','Choose a client port from 1 to 65535 or leave it blank.');
 need(['Route only','GET','HEAD','POST','PUT','DELETE','PATCH'].includes(d.method),1,'method','Select a request method.');
 need(d.monitor!=='custom HTTP'||/^\/[a-zA-Z0-9_./-]{0,160}$/.test(d.healthPath),1,'healthPath','Use a simple HTTP health path such as /health without parameters.');
 need(/^\/[^\s?#]{0,255}$/.test(d.uri),1,'uri','Enter a request path beginning with / and omit query strings.');
 need(d.members.length>=1&&d.members.length<=16,1,'members','Use one to sixteen new backends.');
 const seen=new Set([d.vip,...(existing?.members||[]).map(x=>x.address)]);
 d.members.forEach(({address:ip,port:p},i)=>{
  need(address(ip),1,'ip'+i,'Enter a unicast IPv4 address for backend '+(i+1)+'.');
  need(!seen.has(ip),1,'ip'+i,'Use a different address for each backend and the virtual server.');
  need(port(p),1,'port'+i,'Choose a backend port from 1 to 65535.');
  seen.add(ip);
 });
 need(['tcp','http','https','custom HTTP','none'].includes(d.monitor)&&['round-robin','least-connections-member'].includes(d.balance)&&['TCP','HTTP'].includes(d.kind),1,'monitor','Select a supported transport and pool configuration.');
 if(through===1)return;
 need(!d.tls||!existing&&validPath(d.profile),2,'profile','Choose an existing client SSL profile such as /Common/clientssl.');
 const intents=options.filter(([k])=>d[k]).map(([k,label,module])=>{
  const ref=d[k+'Name'];
  need(!ref||validPath(ref),2,k+'Name','Use a full '+label+' path or leave it blank to request a new policy.');
  return {label,module,reference:ref||null};
 });
 if(through===2)return;
 let delivery,git;
 const targets=['Offline simulation','Configuration dry run','Trusted sandbox VE'].includes(d.strategy)?[]:d.targets.split(',').map(s=>s.trim()).filter(Boolean);
 try{
  delivery=rollout(d.strategy,targets);
  if(d.strategy==='Single device')ensure(address(targets[0]),'Enter the enrolled management IPv4 address.');
  if(d.useGit)ensure(d.url,'Enter the repository URL or turn off Git review.');
  git=d.useGit?gitSettings(d.provider,d.url,d.branch,d.directory,d.approval,d.authentication):null;
 }catch(e){need(false,3,'delivery',e.message)}
 const object='/Common/'+d.name,vs=existing?.name||object+'-vs',pool=existing?.pool||object+'-pool';
 const commands=[],members=[];
 d.members.forEach(({address:ip,port:p},i)=>{
  const node=existing?pool+'-add-'+ip.replaceAll('.','-'):object+'-node'+(i?'-'+(i+1):'');
  commands.push(compileStep({module:'ltm',task:'Create node',object:node,value:ip}));
  members.push(node+':'+p+' { }');
 });
 const verb=existing?'modify':'create';
 let command=verb+' ltm pool '+pool+' members add { '+members.join(' ')+' }';
 if(!existing){
  if(d.monitor==='custom HTTP'){
   const monitor=object+'-health';
   commands.push('create ltm monitor http '+monitor+' defaults-from /Common/http send "GET '+d.healthPath+' HTTP/1.0\\r\\n\\r\\n"');
   command+=' monitor '+monitor;
  }else if(d.monitor!=='none')command+=' monitor /Common/'+d.monitor;
  if(d.balance!=='round-robin')command+=' load-balancing-mode '+d.balance;
 }
 commands.push(command);
 if(!existing){
  let virtual=compileStep({module:d.tls?'ssl':'ltm',task:d.tls?'Create TLS virtual server':'Create virtual server',
    object:vs,value:pool,address:d.vip,port:d.port,profile:d.profile});
  if(d.kind==='HTTP')virtual=virtual.replace('/Common/tcp { }','/Common/tcp { } /Common/http { }');
  commands.push(virtual);
 }
 const batch=commands.join('\n');
 let typed=false;
 try{typed=ruleBatch(batch).length===commands.length}catch{}
 const flow={source:d.source,destination:d.vip,port:Number(d.port),protocol:'tcp',...(d.sourcePort?{source_port:Number(d.sourcePort)}:{}),...(d.kind==='HTTP'?{...(d.method==='Route only'?{}:{method:d.method}),uri:d.uri,hostname:d.hostname}:{})};
 return {vs,pool,batch,flow,git,delivery,targets,typed,intents,shared:existing?.shared||0,modules:[...new Set(['LTM',...(d.tls?['SSL']:[]),...intents.map(x=>x.module)])]};
}
export async function assess(plan,baseline,inspect){
 const tx=await inspect(7,baseline,plan.batch,'17.5.1.6',JSON.stringify(plan.flow));
 const rollback=await boundRecovery(tx,baseline,plan.batch)&&!combinedConstraint(tx);
 const trace=tx.flow;
 const route=!!(trace?.after?.outcome==='POOL'&&trace.after.virtual===plan.vs&&trace.after.pool===plan.pool&&
  trace.rollback?.matches_modeled_path===true&&!trace.review);
 const ready=!!(route&&plan.shared<=1&&rollback&&!plan.intents.length&&tx.change_report?.decision==='READY_FOR_REVIEW'&&tx.staged_count===plan.batch.split('\n').length);
 return {tx,rollback,route,ready};
}
