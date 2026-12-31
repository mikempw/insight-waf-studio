// The supervisor chooses every action. The worker never submits scripts,
// credentials, device selectors, fixture names or rollback instructions.
import {spawn,spawnSync} from 'node:child_process';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {isDeepStrictEqual as same} from 'node:util';
import {join} from 'node:path';
import {privatePaths} from '../lib/controller-store.mjs';
import {openGuest} from '../lib/plan-runtime.mjs';
import {decodeInventory,hash} from '../lib/live-verify.mjs';
import {compileProposal,qualifyTransaction} from '../lib/verified-plan.mjs';
import {attendedLines,builder} from './temporal-attended.mjs';
import {fixtureGroups as fixedGroups,platforms} from './scope106.mjs';
import {mixedBatch} from './qa106-fixtures.mjs';
import {launchBrowser} from './ui106-browser.mjs';
import {extendedOperation,extendedSamples,additionalSamples} from '../public/extended-operations.mjs';
function sample(module,task){
 const op=extendedOperation(module,task);
 return op.compile(op);
}
import {botDiagnosticProgram,parseBotDiagnostic} from './bot107-diagnostic.mjs';
import {combinedGroups,combinedWave,combinedBrowserFixture,requireBrowserBatch} from './combined107-exercise.mjs';
const fixtureGroups={...fixedGroups,...combinedGroups,
 global:['Data center','DNS pool','Wide IP'].map(task=>sample('gtm',task)),
 firewall:['Address list','Rule list','Firewall policy'].map(task=>sample('afm',task)),
 reports:[sample('avr','Analytics profile'),sample('security','Logging profile')],
 names:additionalSamples.slice(0,2),empty:additionalSamples.slice(2),extended:extendedSamples.slice(0,2),settings:extendedSamples.slice(2),mixed:[mixedBatch],browser:[fixedGroups.service[0].split('\n')[0]]};
import {wizardHttp} from './attended-http.mjs';
import {setTimeout as delay} from 'node:timers/promises';
const check=x=>{if(!x)throw Error('QA_UNCONFIRMED')};
const snapshot=/^17\.5\.1\.6 0\.0\.25 (?:nominal|minimum|dedicated) Standalone(?: [a-f0-9]{64}){3}$/;
const waves={...Object.fromEntries(Object.keys(combinedGroups).map(w=>[w,[w]])),global:['global'],firewall:['firewall'],reports:['reports'],names:['names'],empty:['empty'],extended:['extended'],settings:['settings'],mixed:['mixed'],browser:['browser'],core:['service'],edges:['interface','ssl','network','priority']};
export function qaScope(platform,wave){
 return platforms.includes(platform)&&Object.hasOwn(waves,wave)?
  hash(JSON.stringify([platform,wave,waves[wave].map(g=>fixtureGroups[g])])):null;
}
function launch({node,folder,storage,platform,child,wave},phase){
 const file=wave==='browser'||combinedBrowserFixture(wave)?'ui106-child.mjs':'qa106-child.mjs';
 // Three dependent commits and three inverse receipts include a full
 // clone identity check at each handoff. Bound this worker separately.
 const limit=combinedWave(wave)||['global','firewall','reports'].includes(wave)?650000:402000;
 const opts={stdio:['pipe','pipe','pipe'],timeout:limit,windowsHide:true};
 const win=platform==='win32';
 check(child.endsWith('/'+file)&&node.endsWith(win?'/node.exe':'/node'));
 if(win)check(/^\/mnt\/[a-z]\//.test(storage)&&node===join(folder,'node.exe')&&child===join(folder,'..',file));
 if(platform==='docker')return spawn(process.execPath,['test/temporal-pipe.mjs',storage,phase],opts);
 const dir=join(storage,phase);
 if(!win)privatePaths(dir,[],true);
 return spawn(node,[win?'../'+file:child,win?dir[5].toUpperCase()+':'+dir.slice(6):dir],{...opts,cwd:folder});
}
import {virtualStatisticsCommand,parseVirtualStatistics,compareVirtualStatistics} from '../lib/virtual-statistics106.mjs';
// Verify the two idle controls against TMM counters for the isolated, synthetic TMM service only.
// Emit numeric counters, never arbitrary device output. They cannot replace
// an observed HTTP response or authorize any operation.
function statistics(guest){
 const r=spawnSync('/usr/bin/ssh',[...guest,virtualStatisticsCommand+' && sha256sum /proc/sys/kernel/random/boot_id'],
  {encoding:'utf8',timeout:10000,maxBuffer:65536,stdio:['ignore','pipe','ignore']});
 const rows=(r.stdout||'').split('\n').map(s=>s.trim()).filter(line=>
  /^(?:ltm virtual (?:\/Common\/)?qa_vip \{|(?:clientside\.(?:tot|cur)-conns|tot-requests|reset-stats-time) +[0-9]{1,20})$/.test(line));
 const epoch=r.stdout?.trimEnd().split('\n').at(-1)?.split(' ')[0];
 check(!r.error&&r.status===0&&rows.length===4&&/^[a-f0-9]{64}$/.test(epoch));
 const record=parseVirtualStatistics(rows.join('\n    ')+'\n}');
 console.error('Qualification step counters',r.status,rows.join(' '));
 return {record,epoch};
}
export async function exercise106(spec,guest,client,confirm,ref,stage,management){
 const {platform,wave}=spec;
 check(typeof wave==='string'&&qaScope(platform,wave));
 const fixture=wave==='browser'?'node':combinedBrowserFixture(wave);
 const ui=!!fixture;
 if(ui)check(!management&&['1','2'].includes(spec.side));
 const groups=waves[wave].filter(g=>(g==='interface')===!!management);
 check(groups.length);
 const make=await builder();
 const records=[],schedule=[],retained=[];
 for(const group of groups){
  const groupPlans=fixtureGroups[group].map((change,index)=>{
   const result={group,index,digest:hash(change),samples:[]};
   records.push(result);
   return {change,rows:compileProposal(change),result,plan:{format:2,change}};
  });
  if(combinedWave(group)||['extended','settings','names','empty','reports'].includes(group)){
   for(const p of groupPlans)schedule.push({...p,action:'deploy'},{...p,action:'rollback'});
   continue;
  }
  for(const p of groupPlans)schedule.push({...p,action:'deploy'});
  for(const p of groupPlans.reverse())schedule.push({...p,action:'rollback'});
 }
 await confirm();
 if(combinedWave(wave)||['names','empty','global','firewall','reports'].includes(wave)){
  // Keep cold controls separate. No header-dependent diagnostic may
  // substitute for the ordinary service path, or vice versa.
  const first=statistics(guest),samples={};
  for(const traced of [false,true]){
   await delay(25000);
   await confirm();
   const observed=wizardHttp(client,stage,traced);
   samples[traced?'traced':'plain']=observed;
   stage((traced?'traced-':'plain-')+observed);
   if(observed!=='A'.repeat(16))throw Error('SERVICE');
  }
  await delay(5000);
  await confirm();
  const last=statistics(guest);
  check(first.epoch===ref.boot&&last.epoch===ref.boot);
  const counters=compareVirtualStatistics({before:first.record,after:last.record,samples,
   beforeEpoch:first.epoch,afterEpoch:last.epoch});
  if(counters.status!=='MATCH')throw Error('SERVICE_COUNTERS');
 }else if(wave==='settings'||wave==='extended'){
  // Count both complete no-change samples. Never retry, suppress or
  // reinterpret a timeout as success. No operator is started on failure.
  for(const seconds of [0,25]){
   if(seconds)await delay(seconds*1000);
   await confirm();
   const observed=wizardHttp(client,stage);
   stage('control-'+seconds+'-'+observed);
   if(observed!=='A'.repeat(16))throw Error('SERVICE');
  }
 }
 const app=launch(spec,management?'deploy':'recover'),exit=once(app,'close');
 app.stdin.on('error',()=>{});
 app.stderr.on('data',b=>{
  const safe=b.toString().match(/QA106 [a-z]{1,25} [A-Z_]{2,35}|UI106 [a-z-]{1,25}/);
  if(safe)console.error('Qualification step',safe[0]);
 });
 let current,opens,verbs,phases,channel,lines,closed,mode,readiness,complete=false;
 const send=value=>app.stdin.write(JSON.stringify(value)+'\n');
 // Collect only the structure of a failed fixed lab object. Never
 // forward the raw listing or use this diagnostic as a successful read.
 function describeFailure({group,index}){
  const query=({
   firewall:['security firewall address-list qa_addr','security firewall rule-list qa_rules','security firewall policy qa_guard'],
   global:['gtm datacenter studio_east','gtm pool a studio_dns_pool','gtm wideip a shop.example.invalid'],
   reports:['ltm profile analytics qa_avr','security log profile qa_log']
  })[group]?.[index];
  if(!query)return;
  const r=spawnSync('/usr/bin/ssh',[...guest,"unset LC_ALL; tmsh -q -c 'cd /Common; list "+query+"'"],
   {encoding:'utf8',timeout:8000,maxBuffer:8192,stdio:['ignore','pipe','ignore']});
  const allowed=new Set((query+' { } 0 1 addresses rules qa_allow qa_filter place-after last action accept ip-protocol tcp source address-lists rule-list qa_addr qa_rules 192.0.2.17 ip-protocol any log enabled disabled status description East fallback-ip load-balancing-mode 192.0.2.81 studio_dns_pool pools order defaults-from analytics qa').split(' '));
  if(!r.error&&r.status===0)console.error('Qualification step projection',r.stdout.trim().split(/\\s+/).slice(0,64).map(x=>allowed.has(x)?x:'?').join(' '));
 }
 async function frame(end){
  // Continuation frames start with APPLIED or a terminal line. Only the
  // initial frame carries the snapshot, boot identity and inventory.
  let i=readiness?3:0,terminal;
  const {plan,change}=current;
  while(true){
   const {value:line,done}=await lines.next();
   if(done)break;
   check(line.length<=45000000);
   if(i===0)check(line.startsWith('PTY ')&&snapshot.test(line.slice(4)));
   if(i===1)check(/^INFO [a-f0-9]{64} [a-f0-9]{64}$/.test(line));
   if(line.startsWith('PTY ')){
    const snap=line.slice(4);
    if(!plan.original)plan.original=snap;
    check(snap===(mode==='rollback'?plan.changed:plan.original));
   }
   if(line.startsWith('INFO ')){
    const [,boot,untouched]=line.split(' ');
    if(!plan.boot)plan.boot=boot;
    check(boot===plan.boot);
    check(/^[0-9a-f]{64}$/.test(untouched));
    if(!plan.untouched)plan.untouched=untouched;
    check(untouched===plan.untouched);
   }
   if(mode==='inspect'&&i===2){
    const {undo}=await qualifyTransaction(decodeInventory(line),change,plan.original);
    if(ui&&fixture!=='node')requireBrowserBatch(wave,change,undo);
    if(!plan.undo)plan.undo=undo;
    check(undo===plan.undo);
   }
   if(mode==='deploy'&&i===4&&['settings','empty','names'].includes(current.result.group)&&line){
    // Report the structure of the synthetic readback without any device
    // values, profile contents, addresses or deployment credentials.
    const tokens=new Set(['servers','remote-servers','qa_studio','host','remote-port','local-ip','none','514','{','}','display-name','qa','status','false','true','name-servers','default-route-domain','type','sync-only','description']);
    const [row]=current.rows;
    const listing=decodeInventory(line);
    const key=row.key.replace(' /Common/',' Common/');
    const body=listing.split('\n').findIndex(x=>x===key+' {');
    if(body>=0){
     const data=listing.split('\n').slice(body+1).join('\n').split('\n}')[0];
     console.error('Qualification step fields',data.trim().split(/\s+/).slice(0,30).map(v=>tokens.has(v)?v:'value').join(' '));
    }
   }
   if(mode==='deploy'&&line==='INVENTORY_FAILED')describeFailure(current.result);
   if(line.startsWith('APPLIED ')){
    check(mode==='deploy'&&!plan.changed&&snapshot.test(line.slice(8)));
    plan.changed=line.slice(8);
    check(plan.changed!==plan.original);
   }
   if(['RETAINED','RESTORED','CLOSED'].includes(line))terminal=line;
   i++;
   send({line});
   if(!end&&['READY','REVERSIBLE','MONITOR_FAILED','INVENTORY_FAILED'].includes(line)){readiness=line;return}
  }
  const [code]=await closed;
  channel=null;
  send({closed:code});
  if(code!==0)console.error('Qualification step guest exit',mode,code);
  check(end&&code===0);
  if(terminal==='RETAINED'){check(mode==='deploy');retained.push(current)}
  if(terminal==='RESTORED'&&mode==='rollback')check(retained.pop()?.plan===plan);
 }
 // A read-only observer remains bound to this boot and the active HTTP
 // fixture. A failed APPLY must still fail even when the observer finishes.
 async function observedBotApply(){
  await confirm();
  const observer=openGuest(guest,botDiagnosticProgram(ref,current.plan));
  const finished=once(observer,'close');
  const input=createInterface({input:observer.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
  try{
   check((await input.next()).value==='READY');
   await confirm();
   let failure;
   try{
    channel.stdin.write('APPLY\n');
    await frame(false);
   }catch(error){failure=error}
   try{
    await confirm();
    observer.stdin.end('COMPARE\n');
    const result=parseBotDiagnostic((await input.next()).value);
    check((await input.next()).done&&(await finished)[0]===0);
    console.error('Qualification step bot observation',JSON.stringify(result));
    check(result.profile==='PINNED'&&!result.normalizedChanged);
   }catch(error){
    console.error('Qualification step bot observer unconfirmed');
    throw failure??error;
   }
   if(failure)throw failure;
  }finally{
   if(!observer.stdin.writableEnded)observer.stdin.end();
   await finished;
  }
 }
 const port=19601+platforms.indexOf(platform)*2+Number(spec.side)-1;
 let browser,finished=false,recovering=false;
 const advance=()=>{
  check(!current&&!channel);
  current=schedule.shift();
  if(!current){check(!ui);send({action:'finish',change:''});return}
  const {action,change,result}=current;
  const deploy=action==='deploy';
  opens=deploy?['inspect','review','inspect','deploy']:['rollback'];
  verbs=deploy?['CLOSE','APPLY','RETAIN']:['RESTORE'];
  phases=deploy?['before','before','after']:['before'];
  const marker=result.group+'-'+result.index+'-'+action;
  stage(marker);
  console.error('Qualification step',marker);
  if(!ui)send({action,change});
 };
 send({platform,target:ref.target,...(ui?{port,fixture}:{})});
 try{
  for await(const line of attendedLines(app,()=>channel)){
   check(line.length<2048&&!complete);
   const r=JSON.parse(line);
   await confirm();
   // After a failed service sample allow only the inverse's closing
   // handshake and health check. Studio must be able to finish its journal.
   if(recovering)check(['confirm','eof','probe'].includes(r.type));
   if(r.type==='confirm')send({ok:true});
   else if(!ui&&r.type==='ready')advance();
   else if(ui&&r.type==='browser'){
    check(!browser&&typeof r.token==='string'&&/^[a-f0-9]{64}$/.test(r.token)&&
     same(r,{type:'browser',port,fixture,token:r.token}));
    advance();
    browser=launchBrowser(port,r.token,fixture).then(()=>true,error=>{
     const reason=/^BROWSER_[A-Z_]{2,32}$/.test(error.message)?error.message:'BROWSER_UNCONFIRMED';
     console.error('Qualification step',reason);
     app.stdin.end();
     if(app.exitCode===null&&app.signalCode===null)app.kill();
     return false;
    });
   }else if(ui&&r.type==='ready-to-finish'){
    check(!finished&&browser&&same(r,{type:'ready-to-finish'})&&await browser);
    check(!channel&&!opens.length&&!verbs.length&&!phases.length&&!schedule.length&&current.action==='rollback');
    finished=true;
    send({finish:true});
   }else if(r.type==='open'){
    check(!channel&&opens.length);
    mode=opens.shift();
    readiness=null;
    const program=make(mode,current.plan,current.rows);
    check(r.hash===hash(program));
    channel=openGuest(guest,program);
    closed=once(channel,'close');
    lines=createInterface({input:channel.stdout})[Symbol.asyncIterator]();
    await frame(mode==='inspect');
   }else if(r.type==='eof'){
    if(!channel)continue;
    channel.stdin.end();
    const [code]=await closed;
    channel=null;
    send({closed:code});
   }else if(r.type==='verb'){
    const verb=verbs.shift(),n=current.result.samples.length;
    if(channel&&mode==='deploy'&&verb==='RETAIN'&&r.verb==='RESTORE'){
     channel.stdin.write('RESTORE\n');
     await frame(true);
     recovering=true;
     phases=['before'];
     stage('automatic-inverse-returned');
     continue;
    }
    check(channel&&verb===r.verb&&n===({CLOSE:1,APPLY:2,RETAIN:3,RESTORE:3})[verb]);
    check(mode===({CLOSE:'review',APPLY:'deploy',RETAIN:'deploy',RESTORE:'rollback'})[verb]);
    check(readiness===(verb==='RETAIN'?'REVERSIBLE':'READY'));
    if(verb!=='RESTORE')check(current.result.samples.every((value,i)=>value===(management?'MANAGEMENT':
     (i===2&&current.result.group==='priority'?'B':'A').repeat(16))));
    if(verb==='APPLY'&&current.change===combinedGroups['only-bot-strict'][0]){
     await observedBotApply();
    }else{
     channel.stdin.write(verb+'\n');
     await frame(verb!=='APPLY');
    }
    if(ui&&verb==='RETAIN'){check(!opens.length&&!verbs.length&&!phases.length);current=null;advance()}
   }else if(r.type==='probe'){
    check(phases.length&&r.phase===phases.shift());
    const {result,plan}=current;
    const expected=(result.group==='priority'&&r.phase==='after'?'B':'A').repeat(16);
    const sample=management?management(r.phase==='after'?plan.changed.split(' ')[4]:ref.running):wizardHttp(client,stage,false);
    result.samples.push(sample);
    const passed=sample===(management?'MANAGEMENT':expected);
    send({passed});
    if(recovering)stage(passed?'automatic-inverse-healthy':'automatic-inverse-unhealthy');
   }else if(!ui&&r.type==='done'){
    const {action,result}=current;
    check(!channel&&!opens.length&&!phases.length&&!verbs.length&&r.proposal===result.digest);
    const history=['REVIEWED','DISPATCHING','RETAINED'];
    if(action==='rollback'){
     if(['service','global','firewall'].includes(result.group)&&result.index<2)history.push('COVERED','RETAINED');
     history.push('RESTORING','RESTORED');
     result.history=r.history;
    }else{
     check(r.replayRejected===true);
     result.replayRejected=r.replayRejected;
    }
    check(r.status===history.at(-1)&&same(r.history,history));
    current=null;
   }else if(r.type==='complete'){
    if(ui){
     check(finished&&same(r,{type:'complete',history:['REVIEWED','DISPATCHING','RETAINED','RESTORING','RESTORED'],
       delivery:['RETAINED','RESTORED']}));
     Object.assign(current.result,{history:r.history,delivery:r.delivery,signOut:true});
     current=null;
    }
    check(!current&&!schedule.length&&!channel);
    complete=true;
    app.stdin.end();
   }else check(false);
  }
  if(recovering)throw Error('QA_RECOVERED_FAILURE');
  check((await exit)[0]===0&&complete&&!retained.length);
  return records;
 }catch(error){
  const at=error.stack?.split('\n').find(s=>!s.includes('at check ')&&s.includes('qa106.mjs:'))?.match(/qa106\.mjs:(\d+):/);
  console.error('Qualification step',mode??'startup','at',at?.[1]??'caller');
  throw error;
 }finally{
  if(channel){channel.stdin.end();await closed}
  app.stdin.end();
  if(app.exitCode===null&&app.signalCode===null)app.kill();
  await exit;
  // Clean only confirmed retained QA fixtures, in reverse order, within
  // this reservation. The normal rollback program requires a matching
  // post-image, boot, untouched projection and validated inverse. Never
  // retry a rollback after sending its verb without acknowledgement.
  if(!complete&&retained.length&&!(mode==='rollback'&&verbs?.length===0)){
   for(const p of retained.reverse()){
    await confirm();
    stage('fixture-restore-'+p.result.group+'-'+p.result.index);
    const rollback=openGuest(guest,make('rollback',p.plan,p.rows));
    const ended=once(rollback,'close');
    const stream=createInterface({input:rollback.stdout})[Symbol.asyncIterator]();
    const next=async()=>(await stream.next()).value;
    try{
     check(await next()==='PTY '+p.plan.changed);
     check(await next()==='INFO '+p.plan.boot+' '+p.plan.untouched);
     check(decodeInventory(await next()).length>0);
     check(await next()==='READY');
     await confirm();
     rollback.stdin.end('RESTORE\n');
     check(await next()==='RESTORED'&&(await stream.next()).done&&(await ended)[0]===0);
    }finally{rollback.stdin.end();await ended}
   }
  }
 }
}
