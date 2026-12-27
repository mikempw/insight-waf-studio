import {localCall} from './studio-mcp.mjs';
import {planTools} from './plan-tools.mjs';
import {readFileSync} from 'node:fs';
import {once} from 'node:events';
import {openGuest} from './plan-runtime.mjs';
import {createInterface} from 'node:readline';
import {isDeepStrictEqual as same} from 'node:util';
import {hash,submitProgram} from './live-verify.mjs';
import {planJournal} from './plan-journal.mjs';
import {compileProposal,inverseLines,modelListing,qualifyTransaction,requirePlan as check} from './verified-plan.mjs';

const read=f=>readFileSync(new URL(f,import.meta.url),'utf8').replaceAll('\r\n','\n');
const quote=v=>"'"+v.replaceAll("'","'\\''")+"'";
const hex=v=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v);
const snap=/^17\.5\.1\.6 0\.0\.25 (?:nominal|minimum|dedicated) Standalone(?: [a-f0-9]{64}){3}$/;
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
 const modern=action==='inspect'||plan.format===2;
 let probe=read('../offline/src/probe.sh');
 if(modern){
  probe=probe.replace("list recursive' 2>/dev/null | digest","list recursive' 2>/dev/null | stable_virtual_time | digest")
   .replace('scoped_ltm | digest','scoped_ltm | stable_virtual_time | digest');
  check(probe.split('stable_virtual_time | digest').length===3,'IMPLEMENTATION');
 }
 const commit=submitProgram().replace('commit_priority()','commit_plan()')
  .replace('(( $# == 1 ))','(( $# > 0 && $# <= 32 ))');
 check(commit.includes('commit_plan()')&&commit.includes('&& $# <= 32'),'IMPLEMENTATION');
 const keys=rows.flatMap(r=>{
  if(r.create&&r.key.startsWith('ltm virtual '))return [r.key,'ltm virtual-address '+r.command.split(' ')[5].split(':')[0]];
  if(r.create&&r.key.startsWith('net vlan '))return [r.key,'net fdb vlan '+r.object];
  return [r.key];
 });
 const args=action==='inspect'?[]:[
  'forward=('+rows.map(r=>quote(r.command)).join(' ')+')',
  'reverse=('+inverseLines(rows,plan.undo).map(quote).join(' ')+')',
  'original='+quote(plan.original),'changed='+quote(plan.changed||''),'untouched='+quote(plan.untouched)];
 const code=['set -o pipefail','boot=$(sha256sum /proc/sys/kernel/random/boot_id|cut -c1-64) || exit 70',
  read('live-guard.sh'),read('plan-times.sh'),read('plan-profiles.sh'),read('plan-defaults.sh'),read('plan-domain.sh'),
  probe,...['interactive','transport-probe'].map(f=>read('../offline/src/'+f+'.sh')),
  commit,'format='+(modern?'2':'1'),
  'profile_refs='+quote([...new Set(rows.map(r=>r.profile).filter(v=>v&&v!=='/Common/clientssl'))].join('|')),
  'action='+action,'keys='+quote(keys.join('|')),
  'network_plan='+(rows.some(r=>r.module==='net')?'yes':'no'),
  'profiles='+(rows.some(r=>r.profile||r.key.startsWith('ltm profile '))?'yes':'no'),
  ...args,'(',read('plan-guest.sh'),')'].join('\n');
 check(Buffer.byteLength(code)<110000,'BATCH_SIZE');
 return code;
}
async function channel(action,plan,host,work){
 const rows=compileProposal(plan.change);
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
  check((await closed)[0]===0,'EXIT');
 };
 const getBase=async()=>Buffer.from(await next('INVENTORY'),'base64').toString('utf8');
 try{
  const first=await next('CONNECT');
  const [tag,boot,untouched,...extra]=(await next('READINESS')).split(' ');
  check(first.startsWith('PTY ')&&snap.test(first.slice(4))&&tag==='INFO'&&hex(boot)&&hex(untouched)&&!extra.length,'STATE');
  const base=await getBase(),original=first.slice(4);
  if(action==='inspect'){
   await finish(null,'CLOSED');
   return {base,original,boot,untouched};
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

// Inspect explicit object properties, never a substring of another object.
export function readback(rows,text){
 text=modelListing(text);
 for(const r of rows){
  const parts=text.split('\n'+r.key+' {');
  if(text.startsWith(r.key+' {'))parts.unshift('');
  check(parts.length===2,'READBACK_OBJECT');
  const body=parts[1].split('\n}')[0].split('\n').map(x=>x.trim());
  const has=value=>body.includes(value);
  // Require the property on this exact member, never on a sibling.
  const nested=(section,key,field)=>{
   let depth=0,inside=false,matched=0;
   for(const [i,line] of body.entries()){
    if(line==='}'){if(--depth===0)inside=false;continue}
    if(!depth&&line===section+' {')inside=true;
    if(inside&&depth===1&&line===key+' {'&&body[i+1]===field&&body[i+2]==='}')matched++;
    if(line.endsWith(' {'))depth++;
   }
   return matched===1;
  };
  const port=n=>[n,({80:'http',443:'https',8443:'pcsync-https',8080:'webcache'})[n]].filter(Boolean);
  const {value,address,task}=r;
  let ok=false;
  switch(task){
   case 'Priority':{
    const ix=body.findIndex(s=>port(r.port).some(n=>s===r.member+':'+n+' {'));
    ok=ix>=0&&body.slice(ix+1,body.indexOf('}',ix)).includes('priority-group '+value);break;
   }
   case 'Create node':ok=has('address '+value);break;
   case 'Create pool':ok=port(r.port).some(n=>has(value+':'+n+' {'));break;
   case 'Pool monitor':ok=has('monitor '+value);break;
   case 'Virtual server pool':ok=has('pool '+value);break;
   case 'Node connection limit':ok=has('connection-limit '+value)||(value==='0'&&!body.some(s=>s.startsWith('connection-limit ')));break;
   case 'VLAN':ok=has('mtu '+value)||(value==='1500'&&!body.some(s=>s.startsWith('mtu ')));break;
   case 'Create tagged VLAN':{
    const tags=body.filter(s=>s.startsWith('tag ')).map(s=>s.slice(4));
    ok=tags.length===1&&/^[1-9]\d{0,3}$/.test(tags[0])&&Number(tags[0])<=4094&&(value==='auto'||tags[0]===value);
    break;
   }
   case 'Self IP':ok=has('address '+address)&&has('vlan '+value)&&!body.some(s=>s.startsWith('allow-service ')&&s!=='allow-service none');break;
   case 'Route domain':ok=has('id '+value);break;
   case 'Static route':ok=has('network '+value)&&has('gw '+address);break;
   case 'Interface':ok=nested('interfaces',value,'untagged');break;
   case 'Create virtual server':case 'Create TLS virtual server':
    ok=has('pool '+value)&&has('ip-protocol tcp')&&port(r.port).some(n=>has('destination /'+r.object.split('/')[1]+'/'+address+':'+n))&&
     (!r.profile||nested('profiles',r.profile,'context clientside'));break;
   case 'TLS profile':ok=nested('profiles',value,'context clientside');break;
   case 'Client SSL profile':case 'Server SSL profile':ok=has('defaults-from '+value);break;
   case 'Certificate reference':ok=has('defaults-from /Common/clientssl')&&has('cert '+value)&&has('key /Common/default.key');break;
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
  plan={kind:'wizard-v1',format:2,actor,target,change,...info,...await qualifyTransaction(base,change)};
  if(stored)check(same(stored,plan),'DRIFT');
 }
 const test=async phase=>{await host.confirm();check(await probe(phase)===true,'SERVICE')};
 return channel(action,plan,host,async({rows,next,send,expect,finish,getBase})=>{
  const restore=async from=>{
   journal.move(id,from,'RESTORING');
   await finish('RESTORE','RESTORED');
   await test('before');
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
  const post=await next('COMMIT_UNCONFIRMED'),changed=post.slice(8);
  check(post.startsWith('APPLIED ')&&snap.test(changed)&&changed!==plan.original,'POST_STATE');
  const after=await getBase();
  await expect('REVERSIBLE');
  check(db.prepare("UPDATE changes SET plan=? WHERE id=? AND stage='DISPATCHING'").run(
   JSON.stringify({...plan,changed,after:recoveryDigest(after,plan.format)}),id).changes===1,'JOURNAL');
  try{readback(rows,after);await test('after')}catch(e){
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
