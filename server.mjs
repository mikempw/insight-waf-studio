import {controllerAccess,controllerSummary} from './lib/controller-summary.mjs';
import {createApprovalInbox} from './lib/approval-inbox.mjs';
import {openJournal} from './lib/execution-journal.mjs';
import {runAction} from './lib/action-tools.mjs';
import {labClient} from './lab-client.mjs';
import {openRevisions,manageInactive} from './revisions.mjs';
import {createInactive} from './inactive.mjs';
import {stagingTarget} from './compatibility.mjs';
import {mappingFile} from './public/coverage.mjs';
import {scan,feed,dashboard,refreshNvd} from './vulnerabilities.mjs';
import {accessControl,allowed,operation} from './access.mjs';
import {openAudit,outcome} from './audit.mjs';
import {resolve} from 'node:path';
import {controller} from './sandbox.mjs';
import {connector,restrictedResolver} from './connections.mjs';
import http from 'node:http';
import {randomBytes,randomUUID} from 'node:crypto';
import {readFileSync,existsSync,mkdirSync,renameSync,writeFileSync,rmSync,fsyncSync,openSync,closeSync} from 'node:fs';
import {check,compile,fromJSON} from './public/policy.mjs';
import {inventory,plan,transport,sha,render,workspaceRecord} from './fleet.mjs';
import {runDemo} from './lab.mjs';

const env=process.env;
const access=accessControl(env);
const port=Number(env.PORT||8080);
const hosts=new Set(['localhost','127.0.0.1','[::1]'].map(x=>x+':'+port));
const devices=inventory(env.INVENTORY);
const demo=!env.INVENTORY;
const livePlans=env.STUDIO_LIVE_PLANS==='yes';
if(livePlans){
 check((env.BIND||'127.0.0.1')==='127.0.0.1'&&(access.enterprise||env.TOKEN_FILE),
  'Live plans require an authenticated loopback controller.');
 process.umask(0o077);
}
const localSummary=demo&&access.mode==='lab'&&env.BIND==='127.0.0.1'&&env.STUDIO_LOCAL_SUMMARY==='yes';
const writeHold='Device writes disabled. Preview only until MCPD verification, rollback and post-change checks are independently validated.';
check(['yes','no','auto'].includes(env.REQUIRE_SANDBOX_PASS??'auto'),'Invalid sandbox test requirement.');
const requireTest=!demo||env.REQUIRE_SANDBOX_PASS==='yes';
const allowUpdate=env.ALLOW_INACTIVE_UPDATE==='yes';
const allowCreate=env.ALLOW_INACTIVE_CREATE==='yes';
check(demo || access.enterprise || env.TOKEN_FILE,'Configured devices require authentication');
const sessionMinutes=Number(env.SESSION_MINUTES??480);
check(Number.isInteger(sessionMinutes)&&sessionMinutes>=5&&sessionMinutes<=480,'Choose a session length between 5 and 480 minutes.');
check(!env.MANAGEMENT_FILE||access.enterprise||env.TOKEN_FILE,'Restricted management requires authentication.');
const dir=resolve(env.STUDIO_DATA||'./data');
mkdirSync(dir,{recursive:true,mode:0o700});
const audit=openAudit(dir,env);
const rehearsalJournal=access.enterprise?openJournal(dir+'/rehearsals.sqlite'):null;
const rehearsalInbox=rehearsalJournal?createApprovalInbox({journal:rehearsalJournal}):null;
const revisions=allowUpdate?openRevisions(dir,env):null;
const file=dir+'/studio.json';
let db=existsSync(file)?JSON.parse(readFileSync(file,'utf8')):{versions:[],activity:[],simulated:{}};
check(Array.isArray(db?.versions)&&Array.isArray(db.activity)&&db.simulated&&typeof db.simulated==='object'&&
  !Array.isArray(db.simulated)&&(!Object.hasOwn(db,'sources')||Array.isArray(db.sources))&&
  db.versions.every(v=>v?.doc?.policy&&v.hash===sha(render(v.doc))),'Studio data integrity failure. Restore the verified backup.');
let staging=false,testing=false,storageFailed=false;
const approvals=new Map();
function update(change) {
  check(!storageFailed,'Studio storage requires attention.');
  const next=structuredClone(db);
  change(next);
  const temp=file+'.'+randomUUID();
  let fd;
  try{
    // Windows denies FlushFileBuffers on a directory handle. Flush the
    // staged file, then the installed file and verify its bytes on Windows.
    // POSIX also persists the rename by syncing the parent directory.
    const bytes=JSON.stringify(next);
    if(process.platform!=='win32')fd=openSync(dir,'r');
    writeFileSync(temp,bytes,{flag:'wx',mode:0o600,flush:true});
    renameSync(temp,file);
    if(process.platform==='win32')fd=openSync(file,'r+');
    fsyncSync(fd);
    if(process.platform==='win32')check(readFileSync(fd,'utf8')===bytes,'Studio storage verification failed.');
    db=next;
  }catch(e){
    storageFailed=true;
    rmSync(temp,{force:true});
    throw e;
  }finally{if(fd!==undefined)closeSync(fd)}
}
const nvdOnline=env.ALLOW_NVD_SYNC==='yes';
if(nvdOnline)refreshNvd(()=>db,data=>{
  const request=randomUUID(),who={user:'system',role:'service'};
  audit.record(who,'cve/sync','started',request);
  let result;
  try{update(next=>{result=feed(next,data,'NVD')})}
  catch(e){audit.record(who,'cve/sync','failed',request);throw e}
  audit.record(who,'cve/sync','success',request,result);
});
const sessions=new Map();
const sandbox=controller(env);
const management=env.MANAGEMENT_FILE?JSON.parse(readFileSync(env.MANAGEMENT_FILE,'utf8')):null;
const sourceDevices=connector({
  resolve:env.MANAGEMENT_FILE?restrictedResolver(management):undefined,
  read:()=>db.sources??[],
  write:sources=>update(next=>{next.sources=sources})
});
const trusted=labClient(env,owner=>validSession(owner)&&audit.healthy()&&!storageFailed);
function revoke(owner){
  trusted.discard(owner);
  sessions.delete(owner);
  for(const [id,ticket] of approvals)if(ticket.owner===owner)approvals.delete(id);
  sourceDevices.logout(owner);sandbox?.logout(owner);
}
function validSession(owner){
  const session=sessions.get(owner);
  return !!session && session.until>Date.now() && access.current(session);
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
function state({user,role}){
  const stageAllowed=allowed(role,'stage');
  const identity={user,role,mode:access.mode,audit:allowed(role,'audit/report')};
  if(role==='auditor')return {identity,demo,enabled:false,workEnabled:false,versions:[],activity:[],devices:[]};
  return {identity,demo,...(livePlans&&role==='admin'?{livePlans:true}:{}),verifyHost:role==='admin'?trusted.host:null,allowUpdate:false,allowCreate:false,writeHold,
    previewCreate:allowCreate&&allowed(role,'bigip/create-preview'),previewUpdate:allowUpdate&&allowed(role,'bigip/update-preview'),
    requireTest,approvedHosts:role==='admin'?management?.map(t=>t.host)??[]:[],enabled:demo&&stageAllowed,workEnabled:demo&&stageAllowed,staging,testing,versions:db.versions,activity:db.activity,
    devices:devices.map(({id,host,site,group})=>({id,host,site,group,current:demo?db.simulated[id]:undefined}))};
}
function reviewDigest(){
  return sha(JSON.stringify([db.findings??[],db.mappings??[]]));
}
function rehearsalAccount(owner){
  check(rehearsalInbox&&validSession(owner)&&audit.healthy()&&!storageFailed,
    'An active enterprise session and healthy audit store are required.');
  return sessions.get(owner);
}
// Internal adapter hooks. The authenticated session identifies the author.
// These functions are deliberately absent from the HTTP operation list.
function internalRehearsal(owner,op,fn){
  const who=rehearsalAccount(owner),request=randomUUID();
  audit.record(who,op,'started',request);
  let result;
  try{result=fn(who)}
  catch(e){audit.record(who,op,'failed',request);throw e}
  audit.record(who,op,'success',request,{scope:typeof result==='string'?result:result.receipt.scope});
  return result;
}
export function submitRehearsal(owner,plan,receipt){
  return internalRehearsal(owner,'rehearsal/submit',who=>rehearsalInbox.submit(who,plan,receipt));
}
export function takeRehearsal(owner,scope){
  return internalRehearsal(owner,'rehearsal/take',who=>rehearsalInbox.take(who,scope));
}
async function action(path,b,owner,who) {
  if(path.startsWith('/api/deployment/')){
    const valid=()=>livePlans&&who.role==='admin'&&validSession(owner)&&sessions.get(owner)===who&&audit.healthy()&&!storageFailed;
    check(valid(),'Use an authenticated session on the enrolled controller.');
    try{
      const {runPlan}=await import('./scripts/studio-plans.mjs');
      return await runPlan(path.slice('/api/deployment/'.length),b,who.user,valid);
    }catch(e){
      const code=/^[A-Z_]{2,40}$/.test(e.message)?e.message:'UNCONFIRMED';
      throw Error('Live check stopped ('+code+').');
    }
  }
  if(path.startsWith('/api/rehearsal/')){
    check(rehearsalAccount(owner)===who,'Sign in again.');
    if(path==='/api/rehearsal/inbox'){
      check(Object.keys(b).length===0,'The rehearsal inbox takes no arguments.');
      return rehearsalInbox.inbox(who);
    }
    if(path==='/api/rehearsal/approve')return rehearsalInbox.approve(who,b);
    if(path==='/api/rehearsal/reject')return rehearsalInbox.reject(who,b);
    throw Error('Unknown rehearsal operation.');
  }
  if(path==='/api/verify/inspect'||path==='/api/verify/compare'){
    check(owner&&sessions.get(owner)===who&&who.role==='admin','Sign in to the local Studio first.');
    return trusted.action(path.slice('/api/verify/'.length),b,owner);
  }
  if(path==='/api/cve/status')return {...dashboard(db,nvdOnline),reviewDigest:reviewDigest(),mappings:db.mappings??[],mappingDigest:sha(JSON.stringify(db.mappings??[]))};
  if(path==='/api/cve/mappings'){
    check(b.previous===sha(JSON.stringify(db.mappings??[])),'Reference list changed. Refresh the review first.');
    const mappings=b.clear===true?[]:mappingFile(b);
    update(next=>{next.mappings=mappings});
    return {count:mappings.length,evidence:sha(JSON.stringify(mappings))};
  }
  if(path==='/api/cve/scan'||path==='/api/cve/feed'){
    let out;
    update(next=>{out=path==='/api/cve/scan'?scan(next,b):feed(next,b)});
    return out;
  }
  if(path==='/api/setup/status'){
    let controllerState='missing';
    if(sandbox){
      try{
        const status=await sandbox.action('status',{},owner,()=>validSession(owner));
        controllerState=status.recovery?'recovery':status.busy?'busy':'connected';
      }catch{controllerState='unavailable'}
    }
    check(validSession(owner),'Sign in again.');
    return {controllerState,healthy:!storageFailed&&audit.healthy(),auth:access.mode,
      restricted:!!management,devices:sourceDevices.summaries(owner).length,
      provision:!!sandbox&&env.ALLOW_VE_PROVISIONING==='yes',guided:!!sandbox&&env.ALLOW_GUIDED_REPLAY==='yes',
      template:JSON.parse(readFileSync('replay/examples/live.config.json','utf8'))};
  }
  if(path==='/api/audit/report')return audit.report(b);
  if(path==='/api/logout'){revoke(owner);return {ok:true}}
  if(path.startsWith('/api/sandbox/')){
    check(owner && validSession(owner),'Sign in to Studio to access the sandbox.');
    check(sandbox,'No controller configured. Use the sandbox Compose overlay with a dedicated lab VE.');
    return sandbox.action(path.slice('/api/sandbox/'.length),b,owner,()=>validSession(owner),(original,ip)=>sourceDevices.match(owner,original,ip));
  }
  if(path.startsWith('/api/bigip/')){
    check(owner && validSession(owner),'Sign in to Studio to manage device connections.');
    const op=path.slice('/api/bigip/'.length);
    check(!access.enterprise||!['connect','probe'].includes(op)||env.MANAGEMENT_FILE,'Configure the approved management inventory before connecting.');
    const updating=['history','checkpoint','update-preview'].includes(op);
    if(updating||op==='create-preview'){
      check(sessions.get(owner)===who&&who.role==='admin','Sign in with an administrator session.');
      check(!staging&&!testing,'Wait for the current operation to finish.');
      const valid=()=>validSession(owner)&&!storageFailed&&audit.healthy();
      staging=true;
      try{
        const result=await sourceDevices.action(op,b,owner,valid,
          async context=>{
            const review=await (updating?manageInactive(context,b,op,revisions,who.user):createInactive(context,b,true));
            if(op.endsWith('-preview')){
              delete context.session.creation;
              delete context.session.replacement;
              delete review.ticket;
              delete review.until;
              review.writeHold=writeHold;
            }
            return review;
          });
        return {...result,sources:sourceDevices.summaries(owner)};
      }finally{staging=false}
    }
    let scope;
    if(op==='coverage'){
      const cves=new Set((db.findings??[]).filter(r=>r.application===b.application&&r.deployment===b.deployment).map(r=>r.cve));
      check(cves.size,'Select a deployment with existing scanner findings.');
      check(b.reviewDigest===reviewDigest(),'Findings or references changed. Refresh CVE review.');
      scope={cves,mappings:db.mappings??[],reviewDigest:b.reviewDigest,application:b.application,deployment:b.deployment};
    }
    const result=op==='devices'?{}:await sourceDevices.action(op,b,owner,()=>validSession(owner),scope);
    if(scope)check(scope.reviewDigest===reviewDigest(),'Findings or references changed during the check. Refresh CVE review.');
    return {...result,sources:sourceDevices.summaries(owner)};
  }
  if(path==='/api/state') return state(who);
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
    const profiles=[];
    if(!demo)for(const id of p.ids){
      check(validSession(owner),'Session expired.');
      profiles.push(await stagingTarget(transport(devices.find(t=>t.id===id)),p.doc));
    }
    if(!demo){
      const {approval,...preview}=p;
      return {...preview,profiles,writeHold,preview:render(p.doc),findings:rec.findings};
    }
    const ticket=randomUUID();
    if(approvals.size>=100) approvals.delete(approvals.keys().next().value);
    approvals.set(ticket,{owner,profiles,approval:p.approval,until:Date.now()+300000});
    if(workspace)return {profiles,name:p.name,ids:p.ids,ticket,demo:p.demo,hash:p.hash,preview:render(p.doc),findings:rec.findings};
    return {...p,ticket,profiles};
  }
  check(demo&&p.demo&&!staging,'Staging is disabled or already running.');
  const approved=approvals.get(b.ticket);
  approvals.delete(b.ticket);
  check(approved?.approval===p.approval && approved.owner===owner && approved.until>Date.now() && b.confirm===p.name,
    'Review the plan and confirm its exact policy name.');
  staging=true;
  try {
    if(requireTest){
      check(sandbox&&owner&&validSession(owner),'A signed-in sandbox session is required before staging.');
      await sandbox.requireTest(owner,rec.hash,approved.profiles);
      check(validSession(owner),'Session expired. Review again.');
    }
    const results=[];
    for(const device of p.ids){
      if(access.enterprise)check(validSession(owner),'Session expired. Review target state.');
      check(audit.healthy()&&!storageFailed,'Storage unavailable. Check target state.');
      const status='Simulated';
      log({device,name:p.name,hash:p.hash,id:rec.id,demo,status});
      results.push({device,status});
    }
    return {results,hash:p.hash};
  } finally {staging=false}
}
const assets=new Map(['index.html','readiness.mjs','readiness.css','qualification.mjs','rc88-mcpd-index.mjs','rc88-forecast.mjs','rc88-full-lookup.mjs','rc88-preflight.mjs','rc88-native.mjs','rc88-native-worker.js','rc88-name-comparison.mjs','rc88-review-catalog.mjs','rc88-review-catalog-data.mjs','rc88-accepted-review.mjs','rc91-held.mjs','rc91-structural-inverse.mjs','rc91-remedies.mjs','rc91-remedy-data.mjs','rc91-state-data.mjs','rc91-component.mjs','rc91-extended-data.mjs','rc91-triple-builder.mjs','rc88-rejection-review.mjs','rc88-rejection-data.mjs','rc88-recovery-review.mjs','rc88-full-data.mjs','rc91-matrix-data.mjs','rc91-transient-data.mjs','rc91-protocol-data.mjs','rc91-restore-vectors.mjs','rc91-edit-vectors.mjs','rc91-edit-builder.mjs','rc91-edit-baseline.mjs','rc91-restore-data.mjs','rc91-access-builder.mjs','rc91-accessfix-examples.mjs','rc91-health-builder.mjs','rc91-health-examples.mjs','rc91-hostnames-examples.mjs','rc91-tlsparent-examples.mjs','rc91-tlssequence-examples.mjs','rc91-h2-builder.mjs','rc91-h2-examples.mjs','rc91-h2router-examples.mjs','rc91-h2extra-examples.mjs','rc91-transport-review.mjs','rc91-profile-fix.mjs','rc91-profile-orders.mjs','rc91-profile-order-data.mjs','rc91-faststack-builder.mjs','rc91-faststack-flow.mjs','rc91-faststack-data.mjs','rc91-faststack-evidence.mjs','rc91-faststack-vectors.mjs','rc91-fastpath-examples.mjs','rc91-fpcontrol-examples.mjs','rc91-h2mode-examples.mjs','rc91-sni-builder.mjs','rc91-sni-examples.mjs','rc91-tlsstack-examples.mjs','rc91-ceilings-examples.mjs','rc91-limits-examples.mjs','rc91-probes-examples.mjs','rc91-adminflags-examples.mjs','rc91-availability-vectors.mjs','rc91-availability-data.mjs','rc91-availability-builder.mjs','rc91-priority-vectors.mjs','rc91-priority-history.mjs','rc91-priority-evidence.mjs','rc91-priorityedit-data.mjs','rc91-traffic-builder.mjs','rc91-dnat-vectors.mjs','rc91-backlog-vectors.mjs','rc91-dnatwords-data.mjs','rc91-dnat-data.mjs','rc91-backlog-data.mjs','rc91-threshold-vectors.mjs','rc91-threshold-data.mjs','rc91-quorum-data.mjs','rc91-quorum-vectors.mjs','rc91-edge-builder.mjs','rc91-bindings-examples.mjs','rc91-private-examples.mjs','rc91-edge-examples.mjs','rc91-dual-builder.mjs','rc91-dual-data.mjs','rc91-dual-vectors.mjs','rc91-affinity-builder.mjs','rc91-affinity-data.mjs','rc91-affinity-vectors.mjs','rc91-http-builder.mjs','rc91-http-data.mjs','rc91-http-vectors.mjs','rc91-access-examples.mjs','rc91-gateways-examples.mjs','rc91-gateways-alternatives.mjs','rc91-vsix-examples.mjs','rc91-vsix-alternatives.mjs','rc91-gateways-builder.mjs','rc91-iroutes-examples.mjs','rc91-iroutes-alternatives.mjs','rc91-iroutes-builder.mjs','rc91-dnswaf-examples.mjs','rc91-dnswafcustom-examples.mjs','rc91-dnswaf-alternatives.mjs','rc91-dnswaf-builder.mjs','rc91-sites-examples.mjs','rc91-queries-examples.mjs','rc91-sites-builder.mjs','rc91-edit-data.mjs','rc91-order-data.mjs','rc88-paired.mjs','rc88-paired-data.mjs','rc88-review-editor.mjs','rc88-settings-draft.mjs','rc88-service-fixes.mjs','rc88-module-draft.mjs','merge-generator.mjs','rc88-ltm-examples.mjs','rc88-review.mjs','qualification-data.mjs','verification.mjs','rollback-evidence.mjs','plan-actions.mjs','ve-scope107.mjs','file-scope107.mjs','listener-scope107.mjs','application-model.mjs','applications.mjs','applications.css','change-wizard.mjs','operation-exercise.mjs','operation-examples-a.mjs','operation-examples-b.mjs','task-comparison.mjs','platform-task-review.mjs','waf-task-review.mjs','sslo-task-review.mjs','service-task-review.mjs','access-task-review.mjs','reporting-task-review.mjs','extended-operations.mjs','survey-review106.mjs','access-operations.mjs','afm-operations.mjs','dns-operations.mjs','ltm-operations.mjs','platform-operations.mjs','shared-operations.mjs','system-operations.mjs','recorded-batches.mjs','rc91-tmsh.mjs','rc91-tmsh-data.mjs','rc91-merge-forecast.mjs','rc91-pair-builder.mjs','rc91-pair-templates.mjs','rc91-service-comparison.mjs','rc91-comparison-data.mjs','rc91-flow.mjs','rc91-failmore-examples.mjs','rc91-failover-examples.mjs','rc91-failover-builder.mjs','rc91-failover-history.mjs','rc91-methods-examples.mjs','rc91-methodguard-examples.mjs','rc91-methods-builder.mjs','rc91-fireports-examples.mjs','rc91-firefix-examples.mjs','rc91-fireports-builder.mjs','rc91-firewall-builder.mjs','rc91-firewall-alternatives.mjs','rc91-firewall-examples.mjs','rc91-acl-vectors.mjs','rc91-acl.mjs','rc91-acl-data.mjs','rc91-acl-builder.mjs','rc91-persistence-builder.mjs','rc91-sourcemask-builder.mjs','rc91-sourcemask-examples.mjs','rc91-sourcemore-examples.mjs','rc91-httpoptions-builder.mjs','rc91-httpoptions-examples.mjs','rc91-httpchains-examples.mjs','rc91-httpproxy-examples.mjs','rc91-httpmore-examples.mjs','rc91-cookieprofile-builder.mjs','rc91-cookieprofile-examples.mjs','rc91-cookiemore-examples.mjs','rc91-cookielimits-examples.mjs','rc91-cookie-data.mjs','rc91-snat-builder.mjs','rc91-snat-alternatives.mjs','rc91-snat-examples.mjs','rc91-novel-examples.mjs','rc91-holdout-examples.mjs','rc91-repairs-examples.mjs','rc91-translations-examples.mjs','rc91-persistence-alternatives.mjs','rc91-persistence-examples.mjs','rc91-derived-examples.mjs','rc91-acl-comparison.mjs','rc91-acl-merge.mjs','rc91-filter-examples.mjs','rc91-waf-builder.mjs','rc91-waf-alternatives.mjs','rc91-guard-examples.mjs','rc91-waf-examples.mjs','rc91-routing-builder.mjs','rc91-routing-examples.mjs','rc91-priority-builder.mjs','rc91-weight-examples.mjs','rc91-priority-examples.mjs','rc91-selection-builder.mjs','rc91-selection-examples.mjs','rc91-service-builder.mjs','rc91-service-templates.mjs','declaration-review.mjs','verified-alternatives.mjs','merge-examples.mjs','task-evidence.mjs','offline-worker.js','revisions.mjs','coverage.mjs','protection.mjs','cve.mjs','setup.mjs','studio.css','app.mjs','devices.mjs','policy.mjs','import.mjs','workspace.mjs','catalog.mjs','document.mjs','checkpoint.mjs','creation-draft.mjs','traffic.mjs','playback.mjs','wizard.mjs','entities.mjs','comparison.mjs','live.mjs','provision.mjs','reports.mjs'].map(f=>[
  f==='index.html'?'/':'/'+f,{data:readFileSync('public/'+f),mime:f.endsWith('html')?'text/html':f.endsWith('css')?'text/css':'text/javascript'}
]));
assets.get('/').data=Buffer.from(assets.get('/').data.toString().replace('<html lang="en">','<html lang="en" data-auth="'+access.mode+'"'+(localSummary?' data-local-summary="yes"':'')+'>'));
const server=http.createServer(async(req,res)=>{
  function send(code,obj){
    if(req.method==='POST'&&(storageFailed||!audit.healthy()))res.setHeader('X-Studio-Health','degraded');
    res.writeHead(code,{'Content-Type':'application/json'});res.end(JSON.stringify(obj));
  }
  res.setHeader('Cache-Control','no-store');
  res.setHeader('X-Content-Type-Options','nosniff');
  res.setHeader('Cross-Origin-Resource-Policy','same-origin');
  res.setHeader('X-Frame-Options','DENY');
  res.setHeader('Permissions-Policy','camera=(), microphone=(), geolocation=(), payment=()');
  res.setHeader('Referrer-Policy','no-referrer');
  res.setHeader('Content-Security-Policy',"default-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'; worker-src 'self'; connect-src 'self'");
  const host=req.headers.host;
  // Keep the authenticated emergency path reachable during a storage incident.
  // Readiness indicates that the API is serving. Monitor /healthz separately.
  if(req.method==='GET'&&req.url==='/readyz'&&hosts.has(host))return send(200,{serving:true});
  if(req.method==='GET'&&req.url==='/healthz'&&hosts.has(host)){
    const ok=!storageFailed&&audit.healthy();
    return send(ok?200:503,{ok});
  }
  const origin=access.origin?.origin||'http://'+host;
  if((access.enterprise?host!==access.origin.host:!hosts.has(host)) ||
    ((req.headers.origin!==undefined||access.enterprise&&req.method==='POST')&&req.headers.origin!==origin))
    return send(403,{error:'Invalid Studio origin.'});
  if(access.enterprise)res.setHeader('Strict-Transport-Security','max-age=31536000');
  if(req.method==='GET'&&req.url==='/favicon.ico'){res.writeHead(204);return res.end()}
  if(localSummary&&req.method==='GET'&&req.url==='/local-recovery/check'&&
    req.socket.remoteAddress==='127.0.0.1'&&req.headers['x-studio-summary']==='1'&&
    [undefined,'same-origin'].includes(req.headers['sec-fetch-site'])){
    const check=await controllerAccess().catch(()=>null);
    return send(200,{check});
  }
  if(localSummary&&req.method==='GET'&&req.url==='/local-recovery'&&
    req.socket.remoteAddress==='127.0.0.1'&&req.headers['x-studio-summary']==='1'){
    const summary=await controllerSummary().catch(()=>null);
    return send(200,{summary});
  }
  const asset=assets.get(req.url);
  if(req.method==='GET' && asset){
    if(req.url==='/offline-worker.js'||req.url==='/rc88-native-worker.js')res.setHeader('Content-Security-Policy',"default-src 'none'; script-src 'wasm-unsafe-eval'; connect-src 'none'");
    res.writeHead(200,{'Content-Type':asset.mime+'; charset=utf-8'});
    return res.end(asset.data);
  }
  const op=operation(req.url),request=randomUUID();
  let who;
  function deny(code,message){
    audit.record(who,op,'denied',request);
    return send(code,{error:message});
  }
  try{
    if(req.method!=='POST'||req.headers['content-type']!=='application/json')return deny(405,'Use JSON POST.');
    const owner=req.headers['x-studio-session'];
    if(op.startsWith('deployment/')&&(!livePlans||req.socket.remoteAddress!=='127.0.0.1'||req.headers.origin!==origin||req.headers.authorization))
      return deny(403,'Use the local Studio operator session.');
    const direct=op==='session'||!access.enterprise&&req.headers.authorization;
    if(direct){
      who=access.identify(req);
    }else if(validSession(owner)&&access.bound(req,sessions.get(owner)))who=sessions.get(owner);
    if(!who)return deny(401,'Sign in to Studio with an authorized account.');
    let size=0;
    const chunks=[];
    const max=req.url==='/api/cve/feed'?8388608:['/api/cve/mappings','/api/cve/scan'].includes(req.url)?1100000:['/api/sandbox/guided-start','/api/sandbox/guided-review','/api/sandbox/guided-run','/api/bigip/update-preview','/api/bigip/update-inactive','/api/bigip/create-preview','/api/bigip/create-inactive','/api/work-plan','/api/work-stage'].includes(req.url)?9*1024*1024:65536;
    for await(const c of req){
      if((size+=c.length)>max)return deny(413,'Request exceeds the operation size limit.');
      chunks.push(c);
    }
    let body;
    try{body=JSON.parse(Buffer.concat(chunks))}catch{return deny(400,'Invalid JSON request.')}
    if(!body||typeof body!=='object'||Array.isArray(body))return deny(400,'Use a JSON object.');
    // A logout, token rotation or expiry may occur while the body is streaming.
    if(direct){
      const current=access.identify(req);
      if(!current||current.user!==who.user||current.generation!==who.generation)return deny(401,'Sign in again.');
      who=current;
    }else if(!validSession(owner)||!access.bound(req,who))return deny(401,'Session expired.');
    if(!allowed(who.role,op,body))return deny(403,'Your Studio role does not allow this action.');
    // No legacy flag, approval ticket or client assertion authorizes a device write.
    if(['bigip/create-inactive','bigip/update-inactive'].includes(op)||
       (!demo&&['stage','work-stage'].includes(op)))return deny(400,writeHold);
    if(op==='session'){
      for(const id of sessions.keys())if(!validSession(id))revoke(id);
      const own=[...sessions].filter(([,s])=>s.user===who.user);
      const oldest=sessions.size>=32||access.enterprise&&own.length>=4?own[0]:null;
      if(sessions.size>=32&&!oldest)return deny(429,'Studio session limit reached.');
      const session=randomBytes(32).toString('hex');
      const entry={...who,until:Date.now()+sessionMinutes*60000};
      audit.record(who,op,'success',request);
      if(oldest)revoke(oldest[0]);
      access.setCookie(res,entry,sessionMinutes);
      sessions.set(session,entry);
      return send(200,{session});
    }
    if(op==='audit/report'&&!audit.healthy())return send(503,{error:'Audit integrity requires attention.'});
    // Existing authenticated operators must retain emergency stop and logout.
    // Keep the same role, session and controller ownership checks during faults.
    const emergency=op==='sandbox/guided-emergency'||op==='logout';
    function logAction(status,result){
      try{audit.record(who,op,status,request,result)}
      catch(e){
        if(!emergency)throw e;
        console.error(JSON.stringify({auditUnavailable:true,time:new Date().toISOString(),actor:who.user,op,status,request}));
        res.setHeader('X-Studio-Audit','unavailable');
      }
    }
    if(storageFailed&&!emergency&&!['state','sandbox/status','sandbox/guided-status'].includes(op))
      return send(503,{error:'Studio storage requires attention.'});
    if(!['state','audit/report','sandbox/status','sandbox/guided-status','sandbox/ve-status','bigip/devices'].includes(op))
      logAction('started');
    let output;
    try{
      // Report a disabled feature before asking for policy data.
      if(op==='bigip/create-preview')check(allowCreate,'Creation previews are disabled. Set ALLOW_INACTIVE_CREATE=yes and recreate Studio.');
      if(['bigip/history','bigip/checkpoint','bigip/update-preview'].includes(op))
        check(revisions,'Update previews are disabled. Set ALLOW_INACTIVE_UPDATE=yes and recreate Studio.');
      output=await runAction(op,body,input=>action(req.url,input,owner,who));
    }catch(e){
      logAction('failed');
      if(storageFailed&&!emergency)return send(503,{error:'Storage failure. Verify the last change before retrying.'});
      const step=['bigip/probe','bigip/connect'].includes(op)&&['host','tcp','tls','auth','policies'].includes(e.step)?e.step:undefined;
      return send(400,{step,error:e.code || e instanceof TypeError || e instanceof SyntaxError ? 'Operation failed. Check input and local configuration.' : e.message});
    }
    if(op==='logout')access.setCookie(res,null);
    if(!['state','sandbox/status','sandbox/guided-status','sandbox/ve-status','bigip/devices'].includes(op)||output.reported)
      logAction(outcome(output),output);
    send(200,output);
  }catch{
    send(503,{error:'Check authentication secrets and audit integrity. Verify any pending changes before retrying.'});
  }
});
server.once('close',()=>{
  for(const owner of sessions.keys())revoke(owner);
  try{revisions?.close()}finally{
    try{rehearsalJournal?.close()}finally{audit.close()}
  }
});
server.requestTimeout=15000;
server.headersTimeout=10000;
server.maxConnections=64;
server.maxRequestsPerSocket=250;
server.keepAliveTimeout=5000;
server.listen(port,env.BIND||'127.0.0.1',()=>{
  console.log('Insight BIG-IP Studio • http://localhost:'+port+' • '+(livePlans?'connected operator':demo?'simulated fleet':'review only'));
  if(access.temporary) console.log('Temporary operator token: '+access.temporary);
});
