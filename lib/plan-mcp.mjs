import {localCall} from './studio-mcp.mjs';
import {waftProgram} from './waft107-qualification.mjs';
import {ldapProgram,ldapAnchor} from './ldap107-qualification.mjs';
import {signatureProgram,signatureAnchor} from './wafsig107-qualification.mjs';
import {graphProgram,graphAnchor} from './wafgraph107-qualification.mjs';
import {linkSaved107} from './link107-inventory.mjs';
import {udpInventory107} from './udp107-inventory.mjs';
import {udpTrialScope} from './udp107-qualification.mjs';
import {requestTrialScope} from './request107-qualification.mjs';
import {pairedShell,pairedState,requirePaired107} from './paired107.mjs';
import {validatedProbe} from './validation-probe107.mjs';
import {requireProtectionInventory} from './protection107.mjs';
import {extendedReadback} from './scoped-model106.mjs';
import {planTools} from './plan-tools.mjs';
import {readFileSync} from 'node:fs';
import {once} from 'node:events';
import {openGuest} from './plan-runtime.mjs';
import {createInterface} from 'node:readline';
import {isDeepStrictEqual as same} from 'node:util';
import {decodeInventory,hash,submitProgram} from './live-verify.mjs';
import {planJournal} from './plan-journal.mjs';
import {compileProposal,inverseLines,modelListing,qualifyTransaction,requirePlan as check} from './verified-plan.mjs';

const read=f=>readFileSync(new URL(f,import.meta.url),'utf8').replaceAll('\r\n','\n');
const quote=v=>"'"+v.replaceAll("'","'\\''")+"'";
const hex=v=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v);
const snap=/^17\.5\.1\.6 0\.0\.25 (?:nominal|minimum|dedicated) Standalone(?: [a-f0-9]{64}){3}$/;
const stamp=value=>typeof value==='string'&&/^(?:none|[0-9]{4}-[0-9]{2}-[0-9]{2}:[0-9]{2}:[0-9]{2}:[0-9]{2})$/.test(value);
const modes=['review','deploy','rollback','status'];
export function planRequest(action,args){
 check(modes.includes(action)&&args&&Object.getPrototypeOf(args)===Object.prototype,'ACTION');
 if(action==='review'){
  check(same(args,{change:args.change}),'UNEXPECTED_FIELDS');
  compileProposal(args.change);
 }else if(action==='status')check(same(args,{}),'UNEXPECTED_FIELDS');
 else check(same(args,{receipt:args.receipt})&&hex(args.receipt),'RECEIPT');
 return {name:'studio_plan_'+action,arguments:args};
}
// TMOS advances this exact top-level metadata field on an inverse as well.
export function recoveryDigest(listing,format){
 if(format!==2)return hash(listing);
 let vs=false;
 return hash(listing.split('\n').map(line=>{
  if(/^ltm virtual [^ ]+ \{$/.test(line))vs=true;
  if(line==='}')vs=false;
  return vs&&/^    last-modified-time \d{4}-\d\d-\d\d:\d\d:\d\d:\d\d$/.test(line)?
   '    last-modified-time <device-time>':line;
 }).join('\n'));
}
function guestProgram(action,plan,rows){
 if(rows[0].id==='waft')return waftProgram(action,plan,rows);
 if(rows[0].id==='ldap')return ldapProgram(action,plan,rows);
 if(rows[0].id==='wafsig')return signatureProgram(action,plan,rows);
 if(rows[0].id==='wafgraph')return graphProgram(action,plan,rows);
 const modern=action==='inspect'||plan.format===2;
 let probe=read('../offline/src/probe.sh');
 const paired=rows[0].family==='paired107';
 const attachment=paired&&rows[0].id==='attach';
 const link=paired&&rows[0].id==='link';
 const udp=paired&&rows[0].id==='udp';
 if(udp)check(modern,'UDP_SCOPE');
 const request=paired&&rows[0].id==='request';
 if(request)check(modern,'REQUEST_SCOPE');
 if(link)check(modern,'LINK_SCOPE');
 if(attachment&&action!=='inspect')check(modern&&stamp(plan.attachmentStamp),'ATTACHMENT_ANCHOR');
 const strict=paired||rows[0].family==='protection';
 if(modern&&!strict){
  probe=probe.replace("list recursive' 2>/dev/null | digest","list recursive' 2>/dev/null | stable_virtual_time | digest")
   .replace('scoped_ltm | digest','scoped_ltm | stable_virtual_time | digest');
  check(probe.split('stable_virtual_time | digest').length===3,'IMPLEMENTATION');
 }
 let commit=submitProgram().replace('commit_priority()','commit_plan()')
  .replace('(( $# == 1 ))','(( $# > 0 && $# <= 32 ))');
 check(commit.includes('commit_plan()')&&commit.includes('&& $# <= 32'),'IMPLEMENTATION');
 if(attachment||link||request||udp){
  const at='guard_submission && send_line';
  check(commit.split(at).length===2,'IMPLEMENTATION');
  commit=commit.replace(at,(udp?'udp':request?'request':link?'link':'attach')+'_submit_guard "$@" && send_line');
 }
 const keys=rows.flatMap(r=>{
  if(r.create&&r.key.startsWith('ltm virtual '))return [r.key,'ltm virtual-address '+r.command.split(' ')[5].split(':')[0]];
  if(r.create&&r.key.startsWith('net vlan '))return [r.key,'net fdb vlan '+r.object];
  if(r.kind==='sys url-db download-schedule urldb')return ['sys url-db download-schedule /Common/urldb'];
  if(r.kind==='auth partition')return [r.key,'sys folder '+r.object];
  return [r.key];
 });
 const undo=action==='inspect'?[]:inverseLines(rows,plan.undo);
 const monitors=commands=>commands.flatMap(command=>{
  const [op,module,kind,pool,prop,monitor]=command.split(' ');
  return op==='modify'&&module==='ltm'&&kind==='pool'&&prop==='monitor'&&monitor!=='none'?[pool]:[];
 }).join('|');
 const args=action==='inspect'?[]:[
  ...(attachment?['attach_stamp='+quote(plan.attachmentStamp)]:[]),
  'monitor_keys='+quote(monitors(rows.map(r=>r.command))),
  'reverse_monitor_keys='+quote(monitors(undo)),
  'forward=('+rows.map(r=>quote(r.merge??r.command)).join(' ')+')',
  'reverse=('+undo.map(quote).join(' ')+')',
  'original='+quote(plan.original),'changed='+quote(plan.changed||''),'untouched='+quote(plan.untouched)];
 const extended=rows[0].extension;
 const inventory=extended?[
  ...(rows[0].kind==='security firewall address-list'?['extension_address='+quote(rows[0].value)]:[]),
  'extension_kind='+quote(rows[0].kind),'extension_name='+quote(rows[0].object),read('plan-extensions.sh'),
  ...(paired?[pairedShell(rows),read('paired107.sh')]:['gtm','afm','profiles'].includes(rows[0].family)?[read(rows[0].family+'-inventory106.sh')]:
   ['carrier','protection'].includes(rows[0].family)?[read(rows[0].family+'107.sh')]:
   rows[0].candidateOnly?[read('empty-inventory106.sh')]:
   ['sys dns','sys url-db download-schedule urldb'].includes(rows[0].kind)?[read('settings-inventory106.sh')]:[])
 ]:[];
 const program=read('plan-guest.sh');
 let pairedProbe=paired?validatedProbe():'';
 if(attachment||link||request||udp){
  pairedProbe=pairedProbe.replace('coproc LAB { /bin/script','coproc LAB { timeout -k 2 35 /bin/script')
   .replace('stty cols 2048; tmsh -q','stty cols 2048; timeout --foreground -k 1 30 tmsh -q');
  check(pairedProbe.includes('timeout -k 2 35 /bin/script')&&pairedProbe.includes('timeout --foreground -k 1 30 tmsh -q'),'IMPLEMENTATION');
 }
 if(link)pairedProbe=linkSaved107()+pairedProbe;
 if(udp){
  // The generated virtual address is missing from the root listing. Bind
  // its raw namespace alongside the probe's actual scoped LTM digest.
  pairedProbe=[udpInventory107(),`udp_ltm_snapshot() (
 set -o pipefail
 local scoped address
 scoped=$(scoped_ltm | digest) &&
 address=$(timeout -k 1 15 tmsh -q -c 'cd /; list ltm virtual-address recursive' </dev/null 2>&1 | digest) &&
 printf '%s %s' "$scoped" "$address" | digest
)`,pairedProbe].join('\n');
 }
 if(paired&&(rows[0].merge||attachment||udp)){
  // Template data does not appear in the global recursive listing.
  // Bind its separate namespace across review, retention and rollback.
  const line='ltm=$(scoped_ltm | digest) || return 1';
  check(pairedProbe.split(line).length===2,'IMPLEMENTATION');
  const additional=['saved107=$(sha256sum /config/bigip.conf /config/bigip_base.conf | digest) || return 1',
   ...(rows[0].id==='template'?["templates107=$(tmsh -q -c 'cd /; list sys application template recursive' | digest) || return 1"]:udp?['templates107=$(udp_gtm) || return 1']:link?['templates107=$(link_saved) || return 1']:['templates107=none']),
   'ltm=$(printf "%s %s %s" "$ltm" "$saved107" "$templates107" | digest) || return 1'];
  pairedProbe=pairedProbe.replace(line,[udp?'ltm=$(udp_ltm_snapshot) || return 1':line,...additional].join('\n'));
 }
 const code=['set -o pipefail','boot=$(sha256sum /proc/sys/kernel/random/boot_id|cut -c1-64) || exit 70',
  read('live-guard.sh'),read('plan-times.sh'),read('plan-profiles.sh'),read('plan-defaults.sh'),read('plan-domain.sh'),read('plan-monitor.sh'),read('plan-interface.sh'),read('plan-media.sh'),
  ...(paired?[pairedProbe]:[probe,...['interactive','transport-probe'].map(f=>read('../offline/src/'+f+'.sh'))]),
  commit,'format='+(modern?'2':'1'),
  'interface_refs='+quote(rows.filter(r=>r.task==='Interface').map(r=>r.object+','+r.value).join('|')),
  'profile_refs='+quote([...new Set(rows.map(r=>r.profile).filter(v=>v&&v!=='/Common/clientssl'))].join('|')),
  'action='+action,'keys='+quote(keys.join('|')),
  'network_plan='+(rows.some(r=>r.module==='net')?'yes':'no'),
  'profiles='+(rows.some(r=>r.profile||r.key.startsWith('ltm profile '))?'yes':'no'),
  'paired_kind=',...args,...inventory,'(',extended?program.replace('inventory(){','inventory(){ extended_inventory; return $?;'):program,')'].join('\n');
 check(Buffer.byteLength(code)<110000,'BATCH_SIZE');
 return code;
}
async function channel(action,plan,host,work){
 const rows=compileProposal(plan.change);
 if(['wafgraph','wafsig','ldap'].includes(rows[0].id)&&action!=='rollback')requirePaired107(rows);
 if(rows[0].id==='udp'&&rows[0].family==='paired107'){
  if(action==='rollback')check(hex(udpTrialScope)&&plan.udpScope===udpTrialScope,'UDP_SCOPE');
  else requirePaired107(rows);
 }
 if(rows[0].id==='request'&&rows[0].family==='paired107'){
  // A direct MCP call must not open a device for an unqualified proposal.
  // Use the original journal scope for rollback after a later UI change.
  if(action==='rollback')check(plan.requestScope===requestTrialScope,'REQUEST_SCOPE');
  else requirePaired107(rows);
 }
 await host.confirm();
 const child=openGuest(host.guest,guestProgram(action,plan,rows));
 const closed=once(child,'close');
 const lines=createInterface({input:child.stdout})[Symbol.asyncIterator]();
 const next=async reason=>{
  const {value,done}=await lines.next();
  check(!done&&value.length<=45000000,reason);return value;
 };
 const expect=async word=>check(await next(word)===word,word);
 const send=async verb=>{await host.confirm();child.stdin.write(verb+'\n')};
 const finish=async(verb,word)=>{
  if(verb)await send(verb);
  await expect(word);child.stdin.end();
  check((await lines.next()).done&&(await closed)[0]===0,'EXIT');
 };
 const getBase=async(allowEmpty=false)=>decodeInventory(await next('INVENTORY'),allowEmpty);
 try{
  const first=await next('CONNECT');
  const [tag,boot,untouched,...extra]=(await next('READINESS')).split(' ');
  const attachment=rows[0].family==='paired107'&&rows[0].id==='attach';
  const anchor={};
  if(attachment){
   check(extra.length===1&&stamp(extra[0]),'ATTACHMENT_ANCHOR');
   anchor.attachmentStamp=extra.shift();
   if(action!=='inspect')check(anchor.attachmentStamp===plan.attachmentStamp,'DRIFT');
  }
  check(first.startsWith('PTY ')&&snap.test(first.slice(4))&&tag==='INFO'&&hex(boot)&&hex(untouched)&&!extra.length,'STATE');
  const base=await getBase(),original=first.slice(4);
  if(action==='inspect'){
   await finish(null,'CLOSED');
   return {base,original,boot,untouched,...anchor};
  }
  check(plan.boot===boot&&plan.untouched===untouched&&(action==='rollback'?
   plan.changed===original&&plan.after===recoveryDigest(base,plan.format):plan.original===original&&plan.baseline===hash(base)),'DRIFT');
  const reply=await next('MCPD_UNCONFIRMED');
  check(reply!=='DRIFT','DRIFT');
  check(reply!=='FORWARD','MCPD_FORWARD_UNCONFIRMED');
  check(reply!=='INVERSE','MCPD_INVERSE_UNCONFIRMED');
  check(reply==='READY','MCPD_UNCONFIRMED');
  return await work({rows,next,send,expect,finish,getBase});
 }finally{child.stdin.end();await closed}
}

// Parse just the requested multiline TMSH object. Scalar values, empty
// entries and nested sections are distinct. Duplicate names are ambiguous.
function readbackObject(lines,key){
 let result;
 for(let i=0;i<lines.length;i++){
  if(!lines[i].startsWith(key+' '))continue;
  check(!result&&lines[i]===key+' {','READBACK_OBJECT');
  result=new Map();
  const stack=[result];
  while(++i<lines.length&&lines[i]!=='}'){
   const line=lines[i].trim();
   check(lines[i].startsWith(' ')&&line,'READBACK_OBJECT');
   if(line==='}'){
    check(stack.length>1,'READBACK_OBJECT');
    stack.pop();continue;
   }
   const match=/^([^\s{}]+)(?: (.+))?$/.exec(line);
   check(match,'READBACK_OBJECT');
   const [,field,value='']=match,scope=stack.at(-1);
   check(!scope.has(field),'READBACK_VALUE');
   if(value==='{'||value==='{ }'){
    const section=new Map();
    scope.set(field,section);
    if(value==='{')stack.push(section);
   }else{
    check(!/[{}]/.test(value),'READBACK_OBJECT');
    scope.set(field,value);
   }
  }
  check(stack.length===1&&lines[i]==='}','READBACK_OBJECT');
 }
 check(result,'READBACK_OBJECT');
 return result;
}
function readbackProfiles(profiles,row,undo){
 if(!(profiles instanceof Map))return false;
 const expected=new Map();
 if(row.create){
  expected.set('/Common/tcp','all');
  if(row.profile)expected.set(row.profile,'clientside');
 }else{
  // An attachment adds to the original listeners. The validated inverse
  // contains the exact previous profile set and its per-profile contexts.
  if(undo!==undefined){
   const prefix='modify '+row.key+' profiles ';
   const inverse=undo.split('\n').find(line=>line.startsWith(prefix));
   check(inverse,'READBACK_VALUE');
   for(const [,name,context] of inverse.matchAll(/(\/[\w./-]+) \{ (?:context (\w+) )?\}/g))
    expected.set(name,context||'all');
  }
  expected.set(row.value,'clientside');
 }
 if((row.create||undo!==undefined)&&profiles.size!==expected.size)return false;
 for(const [name,context] of expected){
  const entry=profiles.get(name);
  if(!(entry instanceof Map)||(entry.size===0?context!=='all':entry.size!==1||entry.get('context')!==context))return false;
 }
 return true;
}
export function readback(rows,text,undo){
 const lines=modelListing(text).split('\n');
 if(undo!==undefined)inverseLines(rows,undo);
 if(rows[0]?.family==='paired107'){
  check(undo!==undefined&&pairedState(rows,text,true),'READBACK');
  return;
 }
 if(rows[0]?.family==='protection')requireProtectionInventory(rows[0],text);
 for(const r of rows){
  if(r.extension){check(extendedReadback(r,text,undo),'READBACK');continue}
  const fields=readbackObject(lines,r.key);
  const {value,address,task}=r;
  let ok=false;
  switch(task){
   case 'Priority':{
    const members=fields.get('members');
    const entry=members instanceof Map&&members.get(r.member+':'+r.port);
    ok=entry instanceof Map&&entry.get('priority-group')===value;break;
   }
   case 'Create node':ok=fields.get('address')===value;break;
   case 'Create pool':{
    const members=fields.get('members');
    ok=members instanceof Map&&members.size===1&&members.get(value+':'+r.port) instanceof Map;break;
   }
   case 'Pool monitor':ok=fields.get('monitor')===value;break;
   case 'Virtual server pool':ok=fields.get('pool')===value;break;
   case 'Node connection limit':ok=fields.get('connection-limit')===value;break;
   case 'VLAN':ok=(fields.get('mtu')??'1500')===value;break;
   case 'Create tagged VLAN':{
    const tag=fields.get('tag');
    ok=typeof tag==='string'&&/^[1-9]\d{0,3}$/.test(tag)&&Number(tag)<=4094&&(value==='auto'||tag===value);
    break;
   }
   case 'Self IP':ok=fields.get('address')===address&&fields.get('vlan')===value&&(fields.get('allow-service')??'none')==='none';break;
   case 'Route domain':ok=fields.get('id')===value;break;
   case 'Static route':ok=fields.get('network')===value&&fields.get('gw')===address;break;
   case 'Interface':{
    const ports=fields.get('interfaces');
    const port=ports instanceof Map&&ports.get(value);
    ok=port instanceof Map&&ports.size===1&&port.size===1&&port.get('untagged')==='';break;
   }
   case 'Create virtual server':case 'Create TLS virtual server':
    ok=fields.get('pool')===value&&fields.get('ip-protocol')==='tcp'&&
     fields.get('destination')==='/'+r.object.split('/')[1]+'/'+address+':'+r.port&&
     readbackProfiles(fields.get('profiles'),r,undo);break;
   case 'TLS profile':ok=readbackProfiles(fields.get('profiles'),r,undo);break;
   case 'Client SSL profile':case 'Server SSL profile':ok=fields.get('defaults-from')===value;break;
   case 'Certificate reference':ok=fields.get('defaults-from')==='/Common/clientssl'&&fields.get('cert')===value&&fields.get('key')==='/Common/default.key';break;
  }
  check(ok,'READBACK_VALUE');
 }
}

async function execute(action,args,host){
 const {db,target,actor,probe}=host;
 check(hex(target)&&hex(actor),'TARGET');
 const journal=planJournal(db);
 if(action==='status'){
  const row=journal.current(target);
  if(!row)return {status:'AVAILABLE'};
  const p=JSON.parse(row.plan);
  check(p.actor===actor&&p.kind==='wizard-v1','PENDING');
  return {status:row.stage,receipt:row.id,change:p.change,undo:p.undo};
 }
 const id=args.receipt,rollback=action==='rollback';
 const row=id&&journal.read(id);
 if(id)check(row?.target===target&&row.stage===(rollback?'RETAINED':'REVIEWED'),'CONSUMED');
 const stored=id&&JSON.parse(row.plan);
 if(stored)check(stored.actor===actor&&stored.kind==='wizard-v1','SCOPE');
 const change=id?stored.change:args.change;
 let plan=stored;
 if(!rollback){
  const {base,...info}=await channel('inspect',{change},host);
  plan={kind:'wizard-v1',format:2,actor,target,change,...info,...await qualifyTransaction(base,change,info.original)};
  if(stored)check(same(stored,plan),'DRIFT');
 }
 const test=async phase=>{await host.confirm();check(await probe(phase)===true,'SERVICE')};
 return channel(action,plan,host,async({rows,next,send,expect,finish,getBase})=>{
  const restore=async from=>{
   journal.move(id,from,'RESTORING');
   if(rows[0].family==='paired107'&&['attach','link','request','waft','udp','wafgraph','wafsig','ldap'].includes(rows[0].id)){
    await send('RESTORE');
    await expect('DETACHED');
    await test('before');
    await finish('CONFIRM','RESTORED');
   }else{
    await finish('RESTORE','RESTORED');
    await test('before');
   }
   journal.move(id,'RESTORING','RESTORED');
   return {status:rollback?'RESTORED':'RECOVERED_FAILURE'};
  };
  if(rollback)return restore('RETAINED');
  await test('before');
  if(action==='review'){
   await finish('CLOSE','CLOSED');
   return {status:'REVIEWED',receipt:journal.issue(plan),change,undo:plan.undo,risks:plan.risks,decision:plan.decision};
  }
  journal.move(id,'REVIEWED','DISPATCHING');
  await send('APPLY');
  const graph=rows[0].id==='wafgraph';
  if(graph){
   await expect('ATTACH_READY');
   await send('ATTACH');
  }
  const post=await next('COMMIT_UNCONFIRMED'),changed=post.slice(8);
  check(post.startsWith('APPLIED ')&&snap.test(changed)&&changed!==plan.original,'POST_STATE');
  const after=await getBase(true);
  const readiness=await next('REVERSIBLE');
  check(readiness!=='POST_INVERSE','POST_INVERSE');
  check(readiness!=='POST_DRIFT','POST_DRIFT');
  check(['REVERSIBLE','MONITOR_FAILED','INVENTORY_FAILED'].includes(readiness),'REVERSIBLE');
  check(after||readiness==='INVENTORY_FAILED','INVENTORY');
  check(db.prepare("UPDATE changes SET plan=? WHERE id=? AND stage='DISPATCHING'").run(
   JSON.stringify({...plan,changed,after:recoveryDigest(after,plan.format),...(graph?graphAnchor(after):rows[0].id==='ldap'?ldapAnchor(after):rows[0].id==='wafsig'?signatureAnchor(after,plan.signatureRevision):{})}),id).changes===1,'JOURNAL');
  try{check(readiness!=='INVENTORY_FAILED','READBACK');check(readiness==='REVERSIBLE','SERVICE');readback(rows,after,plan.undo);await test('after')}catch(e){
   return {...await restore('DISPATCHING'),reason:e.message==='SERVICE'?'SERVICE':'READBACK'};
  }
  await finish('RETAIN','RETAINED');
  journal.move(id,'DISPATCHING','RETAINED');
  return {status:'RETAINED',receipt:id,change,undo:plan.undo};
 });
}

export async function callPlan(action,args,host){
 const request=planRequest(action,args);
 const entry=planTools[action];
 check(request.name===entry.definition.name,'TOOL');
 return localCall(entry,request.arguments,async input=>{
  planRequest(action,input);
  await host.confirm();
  return execute(action,input,host);
 });
}
