// One local, operator-owned MCP service. The wire accepts identifiers only.
// Target credentials, device verbs and service probes belong to the host.
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {readFileSync} from 'node:fs';
import {createInterface} from 'node:readline';
import {randomBytes} from 'node:crypto';
import {isIPv4} from 'node:net';
import {isDeepStrictEqual} from 'node:util';
import {decodeInventory,hash,strictPair,change,undo,submitProgram} from './live-verify.mjs';

const check=(ok,reason='INCOMPLETE')=>{if(!ok)throw Error(reason)};
const read=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');
const quote=s=>"'"+s.replaceAll("'","'\\''")+"'";
const hex=/^[0-9a-f]{64}$/;
const snapshot=/^17\.5\.1\.6 0\.0\.25 nominal Standalone( [0-9a-f]{64}){3}$/;
export function guestProgram(action){
 check(['review','deploy','rollback'].includes(action));
 return ['set -o pipefail','boot=$(sha256sum /proc/sys/kernel/random/boot_id|cut -c1-64) || exit 70',
  read('live-guard.sh'),read('../offline/src/probe.sh'),read('../offline/src/interactive.sh'),
  read('../offline/src/transport-probe.sh'),submitProgram(),'action='+action,
  'change='+quote(change),'undo='+quote(undo),'(',read('live-guest.sh'),')'].join('\n');
}

export function shape(base,vip,address){
 check(isIPv4(address)&&typeof base==='string'&&typeof vip==='string','PROFILE');
 const ip=/\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b/g;
 const normal=s=>s.replace(ip,v=>{check(isIPv4(v),'ADDRESS');return '<ip>'});
 check(/^\s*destination (?:\/?Common\/)?([0-9.]+):(?:80|http)\s*$/m.exec(vip)?.[1]===address,'VIP');
 check(/^\s*pool (?:\/?Common\/)?qa_origin\s*$/m.test(vip)&&
  (vip.match(/^ltm virtual /gm)??[]).length===1,'POOL_LINK');
 const nodes=[...base.matchAll(/^\s*address ([0-9.]+)\s*$/gm)].map(m=>m[1]);
 check(new Set(nodes).size===2&&nodes.every(isIPv4)&&!nodes.includes(address),'NODES');
 // BIG-IP assigns these three virtual-server fields at creation. Only
 // generalize their scalar values in the compatibility class. plan.vip,
 // both full snapshots and both scoped digests retain the original bytes.
 const stable=vip.replace(/^([ \t]+(?:creation-time|last-modified-time))[ \t]+[^{}\\;\r\n]+$/gm,'$1 <timestamp>')
  .replace(/^([ \t]+vs-index)[ \t]+[0-9]+$/gm,'$1 <index>');
 return hash(JSON.stringify([normal(base),normal(stable)]));
}
export function ledger(db){
 db.exec(`PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL; PRAGMA busy_timeout=3000;
 CREATE TABLE IF NOT EXISTS changes(id TEXT PRIMARY KEY,target TEXT NOT NULL,plan TEXT NOT NULL,stage TEXT NOT NULL,created INTEGER NOT NULL) STRICT;
 CREATE UNIQUE INDEX IF NOT EXISTS unresolved ON changes(target) WHERE stage IN ('DISPATCHING','RETAINED','RESTORING');
 CREATE TABLE IF NOT EXISTS history(id TEXT NOT NULL,stage TEXT NOT NULL,at INTEGER NOT NULL) STRICT;`);
 const transaction=work=>{
  db.exec('BEGIN IMMEDIATE');
  try{work();db.exec('COMMIT')}catch(e){if(db.isTransaction)db.exec('ROLLBACK');throw e}
 };
 const event=(id,status)=>db.prepare('INSERT INTO history VALUES(?,?,?)').run(id,status,Date.now());
 return {
  read:id=>db.prepare('SELECT * FROM changes WHERE id=?').get(id),
  issue(plan){
   const id=randomBytes(32).toString('hex');
   transaction(()=>{
    check(!db.prepare("SELECT 1 FROM changes WHERE target=? AND stage IN ('DISPATCHING','RETAINED','RESTORING')").get(plan.target),'PENDING');
    db.prepare('INSERT INTO changes VALUES(?,?,?,?,?)').run(id,plan.target,JSON.stringify(plan),'REVIEWED',Date.now());
    event(id,'REVIEWED');
   });
   return id;
  },
  move(id,from,to){
   const transitions={REVIEWED:['DISPATCHING'],DISPATCHING:['RETAINED','RESTORING'],RETAINED:['RESTORING'],RESTORING:['RESTORED']};
   check(transitions[from]?.includes(to),'INVALID_TRANSITION');
   transaction(()=>{
    const row=this.read(id);
    check(row&&row.stage===from,'CONSUMED');
    if(from==='REVIEWED'){
     check(row.created<=Date.now()&&Date.now()-row.created<300000,'EXPIRED');
     db.prepare("UPDATE changes SET stage='SUPERSEDED' WHERE target=? AND stage='REVIEWED' AND id<>?").run(row.target,id);
    }
    check(db.prepare('UPDATE changes SET stage=? WHERE id=? AND stage=?').run(to,id,from).changes===1);
    event(id,to);
   });
  }
 };
}

export function request(action,id){
 check(['review','deploy','rollback'].includes(action),'ACTION');
 if(action==='review')check(id===undefined);
 else check(typeof id==='string'&&hex.test(id),'RECEIPT');
 return {name:'studio_priority_'+action,arguments:action==='review'?{}:{receipt:id}};
}
export const tools=['review','deploy','rollback'].map(action=>({
 name:'studio_priority_'+action,inputSchema:{type:'object',additionalProperties:false,
  properties:action==='review'?{}:{receipt:{type:'string',pattern:'^[a-f0-9]{64}$'}},
  required:action==='review'?[]:['receipt']}
}));

export async function invoke(params,host){
 const action=tools.find(t=>t.name===params?.name)?.name.slice('studio_priority_'.length);
 const id=params?.arguments?.receipt;
 check(isDeepStrictEqual(params,request(action,id)),'INVALID_TOOL');
 const {target,guest,probe,address,confirm,journal,profile}=host;
 check(hex.test(target)&&isIPv4(address),'TARGET');
 const rollback=action==='rollback';
 const row=id&&journal.read(id);
 if(id)check(row?.target===target&&row.stage===(rollback?'RETAINED':'REVIEWED'),'CONSUMED');
 await confirm();
 const child=spawn('/usr/bin/ssh',[...guest,'/bin/bash -c '+quote(guestProgram(action))],
  {stdio:['pipe','pipe','ignore'],timeout:220000});
 const closed=once(child,'close');
 child.stdin.on('error',()=>{});
 const lines=createInterface({input:child.stdout})[Symbol.asyncIterator]();
 const next=async stage=>{
  const {value,done}=await lines.next();
  check(!done&&value.length<1048576,stage);return value;
 };
 const ask=async(verb,want)=>{
  await confirm();
  child.stdin.write(verb+'\n');check(await next(verb)===want,verb);
 };
 const finish=async(verb,want)=>{
  await ask(verb,want);child.stdin.end();
  check((await lines.next()).done&&(await closed)[0]===0,'CHANNEL_EXIT');
 };
 const test=async letter=>{
  await confirm();
  check(await probe()===letter.repeat(16),'SERVICE');
  await ask('CHECK','CURRENT');
 };
 try{
  const initial=await next('INITIAL');
  const fields=(await next('MCPD_VALIDATION')).split(' ');
  const [tag,modules,boot]=fields;
  const old=fields.slice(3,10).join(' '),changed=fields.slice(10).join(' ');
  check(tag==='PLAN'&&['asm,ltm','apm,ltm'].includes(modules)&&hex.test(boot)&&
   snapshot.test(old)&&snapshot.test(changed)&&initial==='PTY '+(rollback?changed:old),'STATE');
  const current=decodeInventory(await next('POOL'));
  const vip=decodeInventory(await next('VIRTUAL'));
  check(await next('READY')==='READY','READY');
  const base=rollback?current.replace(/(priority-group +)15(?=\s)/,(_,prefix)=>prefix+'5'):current;
  const fingerprint=shape(base,vip,address);
  check(profile(modules,fingerprint)===true,'UNQUALIFIED_PROFILE');
  const plan={target,modules,boot,old,changed,profile:fingerprint,pool:hash(base),vip:hash(vip),
   proposal:hash(change),inverse:hash(undo)};
  if(row)check(isDeepStrictEqual(JSON.parse(row.plan),plan),'DRIFT');
  const offline=await strictPair(base);
  const result={modules,profile:fingerprint,offline};
  if(rollback){
   await ask('CHECK','CURRENT');
   journal.move(id,'RETAINED','RESTORING');
   await ask('RESTORE','RESTORED');
   await test('A');
   await finish('CLOSE','CLOSED');
   journal.move(id,'RESTORING','RESTORED');
   return {...result,status:'RESTORED'};
  }
  await test('A');
  if(!id){
   await finish('CLOSE','CLOSED');
   return {...result,status:'REVIEWED',receipt:journal.issue(plan),change,undo};
  }
  journal.move(id,'REVIEWED','DISPATCHING');
  await ask('APPLY','APPLIED');
  try{
   await test('B');
  }catch{
   journal.move(id,'DISPATCHING','RESTORING');
   await ask('RESTORE','RESTORED');
   await test('A');
   await finish('CLOSE','CLOSED');
   journal.move(id,'RESTORING','RESTORED');
   return {...result,status:'RECOVERED_FAILURE'};
  }
  await finish('RETAIN','RETAINED');
  journal.move(id,'DISPATCHING','RETAINED');
  return {...result,status:'RETAINED',receipt:id};
 }finally{child.stdin.end();await closed}
}

// Local MCP only. A trusted host binds one operator request to one private
// transport. Reject any attempt to append a command, target or approval.
export function localServer(host){
 let state=0;
 return async msg=>{
  check(msg?.jsonrpc==='2.0','PROTOCOL');
  if(state===0){
   check(msg.method==='initialize'&&msg.params?.protocolVersion==='2025-11-25','INITIALIZE');
   state=1;
   return {jsonrpc:'2.0',id:msg.id,result:{protocolVersion:'2025-11-25',
    serverInfo:{name:'studio-priority',version:'1.0.0'},capabilities:{tools:{listChanged:false}}}};
  }
  if(state===1){
   check(msg.method==='notifications/initialized'&&msg.id===undefined,'HANDSHAKE');
   state=2;return;
  }
  check(state===2&&Number.isSafeInteger(msg.id),'PROTOCOL');
  if(msg.method==='tools/list')return {jsonrpc:'2.0',id:msg.id,result:{tools:structuredClone(tools)}};
  check(msg.method==='tools/call','METHOD');
  state=3;
  const data=await invoke(msg.params,host);
  return {jsonrpc:'2.0',id:msg.id,result:{isError:false,content:[{type:'text',text:JSON.stringify(data)}]}};
 };
}
export async function serveLocal(params,host){
 const send=localServer(host);
 const call=(id,method,params={})=>send({jsonrpc:'2.0',id,method,params});
 const hello=await call(1,'initialize',{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'studio',version:'1.0.0'}});
 check(hello.result.serverInfo.name==='studio-priority');
 await call(undefined,'notifications/initialized');
 check(isDeepStrictEqual((await call(2,'tools/list')).result.tools,tools));
 const response=await call(3,'tools/call',params);
 check(response.id===3&&response.result.isError===false);
 return JSON.parse(response.result.content[0].text);
}
