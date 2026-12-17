import {controller} from './sandbox.mjs';
import {connector,restrictedResolver} from './connections.mjs';
import http from 'node:http';
import {randomBytes,randomUUID,timingSafeEqual} from 'node:crypto';
import {readFileSync,existsSync,mkdirSync,renameSync,writeFileSync} from 'node:fs';
import {check,compile,fromJSON} from './public/policy.mjs';
import {inventory,plan,stage,transport,sha,render,workspaceRecord} from './fleet.mjs';
import {runDemo} from './lab.mjs';

const env=process.env;
const port=Number(env.PORT||8080);
const hosts=new Set(['localhost','127.0.0.1','[::1]'].map(x=>x+':'+port));
const devices=inventory(env.INVENTORY);
const demo=!env.INVENTORY;
const enabled=demo || env.ALLOW_STAGE==='yes';
const workEnabled=demo || (enabled && env.ALLOW_WORKSPACE_STAGE==='yes');
check(demo || env.TOKEN_FILE,'Configured devices require TOKEN_FILE');
const token=env.TOKEN_FILE?readFileSync(env.TOKEN_FILE,'utf8').trim():randomBytes(24).toString('hex');
check(token.length>=32 && /^\S+$/.test(token),'Invalid operator token');
const sessionMinutes=Number(env.SESSION_MINUTES??480);
check(Number.isInteger(sessionMinutes)&&sessionMinutes>=5&&sessionMinutes<=480,'Choose a session length between 5 and 480 minutes.');
check(!env.MANAGEMENT_FILE||env.TOKEN_FILE,'Restricted management requires an operator token file.');
const secret=Buffer.from('Bearer '+token);
const dir=env.STUDIO_DATA||'./data';
mkdirSync(dir,{recursive:true,mode:0o700});
const file=dir+'/studio.json';
let db=existsSync(file)?JSON.parse(readFileSync(file,'utf8')):{versions:[],activity:[],simulated:{}};
let staging=false,testing=false;
const approvals=new Map();
function update(change) {
  const next=structuredClone(db);
  change(next);
  const temp=file+'.'+randomUUID();
  writeFileSync(temp,JSON.stringify(next),{flag:'wx',mode:0o600,flush:true});
  renameSync(temp,file);
  db=next;
}
const sessions=new Map();
const sandbox=controller(env);
const sourceDevices=connector({
  resolve:env.MANAGEMENT_FILE?restrictedResolver(JSON.parse(readFileSync(env.MANAGEMENT_FILE,'utf8'))):undefined,
  read:()=>db.sources??[],
  write:sources=>update(next=>{next.sources=sources})
});
function revoke(owner){
  sessions.delete(owner);
  for(const [id,ticket] of approvals)if(ticket.owner===owner)approvals.delete(id);
  sourceDevices.logout(owner);sandbox?.logout(owner);
}
function validSession(owner){
  return sessions.has(owner) && sessions.get(owner)>Date.now();
}
setInterval(()=>{
  for(const owner of sessions.keys())if(!validSession(owner))revoke(owner);
  sourceDevices.prune();
},30000).unref();
function log(row){
  update(next=>{
    next.activity.unshift({...row,time:new Date().toISOString()});
    next.activity.length=Math.min(next.activity.length,500);
    if(row.status==='Simulated') next.simulated[row.device]=row.name;
  });
}
function state(){
  return {demo,enabled,workEnabled,staging,testing,versions:db.versions,activity:db.activity,
    devices:devices.map(({id,host,site,group})=>({id,host,site,group,current:demo?db.simulated[id]:undefined}))};
}
async function action(path,b,owner) {
  if(path==='/api/logout'){revoke(owner);return {ok:true}}
  if(path.startsWith('/api/sandbox/')){
    check(owner && validSession(owner),'Sign in to Studio to access the sandbox.');
    check(sandbox,'No controller configured. Use the sandbox Compose overlay with a dedicated lab VE.');
    return sandbox.action(path.slice('/api/sandbox/'.length),b,owner,()=>validSession(owner),(original,ip)=>sourceDevices.match(owner,original,ip));
  }
  if(path.startsWith('/api/bigip/')){
    check(owner && validSession(owner),'Sign in to Studio to manage device connections.');
    const op=path.slice('/api/bigip/'.length);
    const result=op==='devices'?{}:await sourceDevices.action(op,b,owner,()=>validSession(owner));
    return {...result,sources:sourceDevices.summaries(owner)};
  }
  if(path==='/api/state') return state();
  if(path==='/api/save'){
    const doc=compile(b.draft);
    const hash=sha(render(doc));
    const previous=db.versions.find(v=>v.doc.policy.name===doc.policy.name);
    check(previous?.hash!==hash,'This matches the most recent revision.');
    check(db.versions.length<500,'History is full. Archive the data volume first.');
    const row={id:randomUUID(),time:new Date().toISOString(),n:(previous?.n??0)+1,doc,hash};
    update(next=>next.versions.unshift(row));
    return row;
  }
  if(path==='/api/replay'){
    check(!testing,'Replay is busy.');
    testing=true;
    try {return await runDemo(b.scenario)}
    finally {testing=false}
  }
  const workspace=path==='/api/work-plan'||path==='/api/work-stage';
  check(workspace||['/api/plan','/api/stage'].includes(path),'Unknown action.');
  if(workspace)check(owner&&validSession(owner),'Sign in to review a workspace policy.');
  const rec=workspace?workspaceRecord(b.raw):db.versions.find(x=>x.id===b.id);
  check(rec,'Save or select a policy first.');
  if(!workspace)fromJSON(rec.doc);
  const p=plan(rec,b.ids,devices);
  if(path==='/api/plan'||path==='/api/work-plan'){
    const ticket=randomUUID();
    if(approvals.size>=100) approvals.delete(approvals.keys().next().value);
    approvals.set(ticket,{owner,approval:p.approval,until:Date.now()+300000});
    if(workspace)return {name:p.name,ids:p.ids,ticket,demo:p.demo,hash:p.hash,preview:render(p.doc),findings:rec.findings};
    return {...p,ticket};
  }
  check((workspace?workEnabled:enabled) && !staging,'Staging is disabled or already running.');
  const approved=approvals.get(b.ticket);
  approvals.delete(b.ticket);
  check(approved?.approval===p.approval && approved.owner===owner && approved.until>Date.now() && b.confirm===p.name,
    'Review the plan and confirm its exact policy name.');
  staging=true;
  try {
    const results=[];
    for(const device of p.ids){
      const t=devices.find(x=>x.id===device);
      const row={device,name:p.name,hash:p.hash,id:rec.id,demo};
      let status='Simulated';
      if(!demo){
        log({...row,status:'Import requested'});
        try {await stage(p,transport(t)); status='Staged'}
        catch {status='Check device'}
      }
      log({...row,status});
      results.push({device,status});
      if(status==='Check device') break;
    }
    return {results};
  } finally {staging=false}
}
const assets=new Map(['index.html','studio.css','app.mjs','devices.mjs','policy.mjs','import.mjs','workspace.mjs','catalog.mjs','document.mjs','checkpoint.mjs','traffic.mjs','playback.mjs','wizard.mjs','entities.mjs','comparison.mjs','live.mjs','provision.mjs'].map(f=>[
  f==='index.html'?'/':'/'+f,{data:readFileSync('public/'+f),mime:f.endsWith('html')?'text/html':f.endsWith('css')?'text/css':'text/javascript'}
]));
const server=http.createServer(async(req,res)=>{
  function send(code,obj){res.writeHead(code,{'Content-Type':'application/json'});res.end(JSON.stringify(obj))}
  res.setHeader('Cache-Control','no-store');
  res.setHeader('X-Content-Type-Options','nosniff');
  res.setHeader('Cross-Origin-Resource-Policy','same-origin');
  res.setHeader('X-Frame-Options','DENY');
  res.setHeader('Permissions-Policy','camera=(), microphone=(), geolocation=(), payment=()');
  res.setHeader('Referrer-Policy','no-referrer');
  res.setHeader('Content-Security-Policy',"default-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'; worker-src 'self'; connect-src 'self'");
  const host=req.headers.host;
  if(!hosts.has(host) || (req.headers.origin && req.headers.origin!=='http://'+host)) return send(403,{error:'Local access only.'});
  if(req.method==='GET' && req.url==='/healthz') return send(200,{ok:true});
  const asset=assets.get(req.url);
  if(req.method==='GET' && asset){
    res.writeHead(200,{'Content-Type':asset.mime+'; charset=utf-8'});
    return res.end(asset.data);
  }
  const auth=Buffer.from(req.headers.authorization||'');
  const owner=req.headers['x-studio-session'];
  const operator=auth.length===secret.length && timingSafeEqual(auth,secret);
  if(!operator && !validSession(owner))return send(401,{error:'Sign in to Studio with the current operator token.'});
  if(req.method!=='POST'||req.headers['content-type']!=='application/json') return send(405,{error:'Use JSON POST.'});
  try{
    let size=0;
    const chunks=[];
    const max=['/api/sandbox/guided-start','/api/sandbox/guided-review','/api/sandbox/guided-run','/api/work-plan','/api/work-stage'].includes(req.url)?1100000:65536;
    for await(const c of req) {
      if((size+=c.length)>max) return send(413,{error:'Request exceeds the operation size limit.'});
      chunks.push(c);
    }
    const body=JSON.parse(Buffer.concat(chunks));
    if(req.url==='/api/session'){
      if(!operator)return send(401,{error:'Check the Studio operator token.'});
      if(sessions.size>=32)revoke(sessions.keys().next().value);
      const session=randomBytes(32).toString('hex');
      sessions.set(session,Date.now()+sessionMinutes*60000);
      return send(200,{session});
    }
    const output=await action(req.url,body,owner);
    send(200,output);
  }catch(e){
    send(400,{error:e.code || e instanceof TypeError || e instanceof SyntaxError ? 'Operation failed. Check input and local configuration.' : e.message});
  }
});
server.requestTimeout=15000;
server.headersTimeout=10000;
server.maxConnections=64;
server.maxRequestsPerSocket=250;
server.keepAliveTimeout=5000;
server.listen(port,env.BIND||'127.0.0.1',()=>{
  console.log('Insight WAF Studio • http://localhost:'+port+' • '+(demo?'simulated fleet':enabled?'device staging enabled':'review only'));
  if(!env.TOKEN_FILE) console.log('Temporary operator token: '+token);
});
