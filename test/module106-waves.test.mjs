// Exercise the checked-in wave scheduler, scope hashes, script builder and
// model registry with in-memory workers, inventories, probes and journals.
// No guest program is executed. None of these records is device evidence.
import test from 'node:test';
import assert from 'node:assert/strict';
import {registerHooks} from 'node:module';
import {EventEmitter} from 'node:events';
import {PassThrough} from 'node:stream';
import {hash} from '../lib/live-verify.mjs';
import {compileProposal,qualifyTransaction,inverseLines} from '../lib/verified-plan.mjs';
import {readback} from '../lib/plan-mcp.mjs';
import {builder} from './temporal-attended.mjs';
import {vectors} from './module106-survey.mjs';

const platforms=['win32','linux','docker'];
const waveIds={global:['datacenter','gtm-pool','wide-ip'],firewall:['address-list','rule-list','policy'],reports:['analytics','logging']};
const waves=Object.fromEntries(Object.entries(waveIds).map(([wave,ids])=>
 [wave,ids.map(id=>vectors().find(([name])=>name===id)[1].at(-1))]));
const levels=['afm','asm','avr','gtm','ltm'].map(name=>'sys provision '+name+' { level nominal }\n').join('');
const entries={
 global:['gtm datacenter /Common/studio_east { description East }',
  'gtm pool a /Common/studio_dns_pool { fallback-ip 192.0.2.81 load-balancing-mode fallback-ip }',
  'gtm wideip a /Common/shop.example.invalid { pools { /Common/studio_dns_pool { order 0 } } }'],
 firewall:['security firewall address-list /Common/qa_addr { addresses { 192.0.2.17 } }',
  'security firewall rule-list /Common/qa_rules { rules { qa_allow { action accept ip-protocol tcp source { address-lists { /Common/qa_addr } } } } }',
  'security firewall policy /Common/qa_guard { rules { qa_filter { rule-list /Common/qa_rules } } }'],
 reports:['ltm profile analytics /Common/qa_avr { defaults-from /Common/analytics }','security log profile /Common/qa_log { description qa }']
};
const stock=['all','defaults','management'].map(name=>'security firewall rule-list /Common/_sys_self_allow_'+name+' { }\n').join('');
const logs=['"Common/Log all requests"','"Common/Log illegal requests"','Common/global-network',
 'Common/internal-remote-logger-cloud-security-services','Common/local-bot-defense','Common/local-dos']
 .map(name=>'security log profile '+name+' { }\n').join('');
function projection(wave,i,row,after){
 const addition=after?entries[wave][i]+'\n':'';
 if(wave==='global')return levels+(i===2?entries.global[1]+'\n':'')+addition+'# studio-gtm '+row.kind+' COMPLETE\n';
 if(wave==='firewall')return levels+'# studio-afm '+row.key+'\n'+stock+
  entries.firewall.slice(0,i).map(s=>s+'\n').join('')+addition;
 return levels+(i?logs:'ltm profile analytics Common/analytics { defaults-from none }\n')+addition;
}
const sample='A'.repeat(16),boot=hash('simulated boot');
const snapshot=n=>'17.5.1.6 0.0.25 nominal Standalone '+[0,1,2].map(i=>hash(n+'-'+i)).join(' ');
const b64=s=>Buffer.from(s).toString('base64');
const make=await builder();
async function fixture(wave,change,index){
 const rows=compileProposal(change),[row]=rows;
 assert.equal(rows.length,1);
 assert.equal(row.family,({global:'gtm',firewall:'afm',reports:'profiles'})[wave]);
 const before=projection(wave,index,row,false),after=projection(wave,index,row,true);
 const original=snapshot(wave==='reports'?0:index),changed=snapshot(index+1);
 const result=await qualifyTransaction(before,change,original);
 assert.equal(result.decision,'REVIEW');
 assert.equal(result.baseline,hash(before));
 assert.deepEqual(inverseLines(rows,result.undo),['delete '+row.key]);
 readback(rows,after,result.undo);
 assert.throws(()=>readback(rows,before,result.undo));
 await assert.rejects(qualifyTransaction(after,change,original));
 await assert.rejects(qualifyTransaction(before.replace('avr','apm'),change,original));
 const plan={format:2,change,original,undo:result.undo,untouched:hash('other-'+change),boot};
 const programs={};
 for(const mode of ['inspect','review','deploy','rollback']){
  const script=make(mode,mode==='rollback'?{...plan,changed}:plan,rows);
  assert.ok(script.includes(row.family+'_inventory()'));
  programs[mode]=hash(script);
 }
 const retained=['REVIEWED','DISPATCHING','RETAINED'];
 const history=[...retained,...(wave!=='reports'&&index<2?['COVERED','RETAINED']:[]),'RESTORING','RESTORED'];
 return {change,index,original,changed,before,after,programs,plan,retained,history};
}

// Replace only direct dependencies of a private supervisor import. Stub
// every process launcher before any wave is invoked, even on failure paths.
const url=new URL('./qa106.mjs?mock-waves',import.meta.url);
const proxy='data:text/javascript,'+encodeURIComponent(`
 export {join} from 'node:path/posix';
 export let spawn,spawnSync,privatePaths,wizardHttp,builder,attendedLines,openGuest;
 export const setTimeout=async()=>{};
 export function use(io){({spawn,spawnSync,privatePaths,wizardHttp,builder,attendedLines,openGuest}=io)}
`);
const intercepted=new Set(['node:child_process','node:path','node:timers/promises','../lib/controller-store.mjs',
 '../lib/plan-runtime.mjs','./attended-http.mjs','./temporal-attended.mjs']);
const hooks=registerHooks({resolve(specifier,ctx,next){
 if(ctx.parentURL===url.href&&intercepted.has(specifier))return {shortCircuit:true,url:proxy};
 return next(specifier,ctx);
}});
let qa;
try{qa=await import(url.href)}finally{hooks.deregister()}
const {use}=await import(proxy);

test('nine scopes pin each exact platform, group, order and command without dependency duplication',()=>{
 const seen=new Set();
 for(const platform of platforms)for(const [wave,changes] of Object.entries(waves)){
  const scope=qa.qaScope(platform,wave);
  assert.equal(scope,hash(JSON.stringify([platform,wave,[changes]])));
  assert.notEqual(scope,hash(JSON.stringify([platform,wave,[changes.toReversed()]])));
  assert.notEqual(scope,hash(JSON.stringify([platform,wave,[changes.slice(1)]])));
  seen.add(scope);
 }
 assert.equal(seen.size,9);
 for(const [platform,wave] of [['windows','global'],['linux','__proto__'],['docker','report']])
  assert.equal(qa.qaScope(platform,wave),null);
});

test('the controller refuses missing retained parents and a combined multi-create batch',async()=>{
 for(const [wave,index] of [['global',2],['firewall',1],['firewall',2]]){
  const change=waves[wave][index],[row]=compileProposal(change);
  const before=projection(wave,index,row,false);
  const missing=before.replace(entries[wave][index-1]+'\n','');
  assert.notEqual(before,missing);
  await assert.rejects(qualifyTransaction(missing,change,snapshot(index)));
  assert.throws(()=>compileProposal(waves[wave].join('\n')),/EXTENDED_SINGLE_OPERATION/);
 }
});

function guestFrame(f,mode,restores){
 const child=new EventEmitter(),out=child.stdout=new PassThrough();
 const emit=line=>out.write(line+'\n');
 let ended=false;
 const end=()=>{
  if(ended)return;
  ended=true;
  out.end();
  setImmediate(()=>child.emit('close',0));
 };
 const write=text=>{
  const verb=text.trim();
  if(verb==='APPLY'){
   emit('APPLIED '+f.changed);emit(b64(f.after));emit('REVERSIBLE');
  }else{
   if(verb==='RESTORE')restores.push(f.index);
   emit(({CLOSE:'CLOSED',RETAIN:'RETAINED',RESTORE:'RESTORED'})[verb]);
   end();
  }
 };
 child.stdin={write,end(text){if(text)write(text);end()}};
 const reverse=mode==='rollback';
 emit('PTY '+(reverse?f.changed:f.original));
 emit('INFO '+boot+' '+f.plan.untouched);
 emit(b64(reverse?f.after:f.before));
 if(mode==='inspect'){emit('CLOSED');end()}else emit('READY');
 return child;
}

async function simulate(platform,wave,fault=''){
 const fixtures=await Promise.all(waves[wave].map((cmd,i)=>fixture(wave,cmd,i)));
 const expected=wave==='reports'?[0,-1,1,-2]:[0,1,2,-3,-2,-1];
 const outgoing=[],restores=[],observed=[],stages=[];
 let probes=0,launched=0;
 const app=new EventEmitter();
 app.stderr=new PassThrough();
 app.stdin=Object.assign(new EventEmitter(),{
  write(text){outgoing.push(JSON.parse(text))},
  end(){if(app.exitCode===null){app.exitCode=0;app.emit('close',0)}}
 });
 app.signalCode=app.exitCode=null;
 async function* worker(){
  for(const step of expected){
   const deploy=step>=0,index=deploy?step:-step-1;
   const f=fixtures[index];
   yield JSON.stringify({type:'ready'});
   const {action,change}=outgoing.at(-1);
   assert.equal(action,deploy?'deploy':'rollback');
   assert.equal(change,f.change);
   observed.push(step);
   const open=mode=>JSON.stringify({type:'open',hash:f.programs[mode]});
   const verb=verb=>JSON.stringify({type:'verb',verb});
   const probe=phase=>JSON.stringify({type:'probe',phase});
   if(deploy){
    yield open('inspect');yield open('review');yield probe('before');yield verb('CLOSE');
    yield open('inspect');yield open('deploy');yield probe('before');yield verb('APPLY');
    yield probe('after');yield verb('RETAIN');
   }else{
    yield open('rollback');yield verb('RESTORE');yield probe('before');
    if(fault==='lost-ack')throw Error('SYNTHETIC_ROLLBACK_ACK');
   }
   yield JSON.stringify({type:'done',proposal:hash(change),status:deploy?'RETAINED':'RESTORED',
    replayRejected:fault!=='replay',history:deploy?f.retained:f.history});
   if(deploy&&index===1&&fault==='interrupt')throw Error('SYNTHETIC_INTERRUPTION');
  }
  yield JSON.stringify({type:'ready'});
  assert.deepEqual(outgoing.at(-1),{action:'finish',change:''});
  yield JSON.stringify({type:'complete'});
 }
 use({
  builder:async()=>make,attendedLines:worker,privatePaths:()=>{},
  spawn(){launched++;return app},
  spawnSync(){
   const count=probes*16;
   const requests=count&&fault==='counters'?count-1:count;
   const stdout=['ltm virtual /Common/qa_vip {','clientside.cur-conns 0','clientside.tot-conns '+count,
    'tot-requests '+requests,'}',boot+'  /proc/sys/kernel/random/boot_id',''].join('\n');
   return {stdout,status:0};
  },
  wizardHttp(){probes++;return sample},
  openGuest(guest,program){
   const digest=hash(program);
   for(const f of fixtures)for(const [mode,expectedHash] of Object.entries(f.programs))
    if(digest===expectedHash)return guestFrame(f,mode,restores);
   assert.fail('Unexpected guest program');
  }
 });
 const spec={platform,wave,side:'1',folder:'/fake/app',storage:'/mnt/c/fake',
  node:'/fake/app/'+(platform==='win32'?'node.exe':'node'),child:'/fake/qa106-child.mjs'};
 const attempt=qa.exercise106(spec,[],{},async()=>true,{target:hash('synthetic'),boot},s=>stages.push(s));
 if(fault){
  const error=({interrupt:'SYNTHETIC_INTERRUPTION',replay:'QA_UNCONFIRMED',counters:'SERVICE_COUNTERS','lost-ack':'SYNTHETIC_ROLLBACK_ACK'})[fault];
  await assert.rejects(attempt,{message:error});
  assert.equal(launched,fault==='counters'?0:1);
  assert.deepEqual(restores,({interrupt:[1,0],replay:[0],counters:[],'lost-ack':[2]})[fault]);
  return;
 }
 const records=await attempt;
 assert.equal(launched,1);
 assert.deepEqual(observed,expected);
 assert.deepEqual(restores,wave==='reports'?[0,1]:[2,1,0]);
 assert.equal(probes,2+fixtures.length*4);
 assert.deepEqual(records,fixtures.map(f=>({group:wave,index:f.index,digest:hash(f.change),
  samples:Array(4).fill(sample),history:f.history,replayRejected:true})));
 assert.ok(stages.includes('plain-'+sample)&&stages.includes('traced-'+sample));
}
for(const platform of platforms)for(const wave of Object.keys(waves))
 test(platform+' '+wave+' uses the synthetic journal in dependency order',()=>simulate(platform,wave));
test('worker interruption unwinds only retained prerequisites in reverse order',()=>simulate('linux','firewall','interrupt'));
test('missing replay protection stops the wave and restores the retained object',()=>simulate('docker','global','replay'));
test('counter disagreement prevents worker startup and all writes',()=>simulate('win32','reports','counters'));
test('no duplicate restore or blind parent removal after a lost rollback acknowledgement',()=>simulate('linux','global','lost-ack'));
