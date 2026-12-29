import {test} from 'node:test';
import assert from 'node:assert/strict';
import {runInNewContext} from 'node:vm';
import {readFileSync,existsSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {nativePath} from '../lib/plan-runtime.mjs';
import {draft,sampleConfig,inventory,applicationPlan,assess,emptyBase,compareApps} from '../public/application-model.mjs';
import {applicationLiveLimits} from '../public/applications.mjs';
import {compileProposal} from '../lib/verified-plan.mjs';

const shop=()=>({...draft(),name:'shop',hostname:'shop.example.com',vip:'192.0.2.10',
 members:[{address:'192.0.2.31',port:'80'},{address:'192.0.2.32',port:'8080'}]});
test('application guidance explains each incompatible command without weakening the typed proposal',()=>{
 let supported=0;
 for(const tls of [false,true])for(const count of [1,2])for(const kind of ['HTTP','TCP'])for(const monitor of ['tcp','none']){
  const d={...shop(),tls,kind,monitor,members:shop().members.slice(0,count)};
  const plan=applicationPlan(d),before=structuredClone(d);
  const message=applicationLiveLimits(d,plan).join(' ');
  assert.equal(message.includes('HTTP listener profile'),kind==='HTTP');
  assert.equal(message.includes('multiple backends'),count>1);
  assert.equal(message.includes('health monitor'),monitor!=='none');
  assert.deepEqual(d,before);
  if(plan.typed){
   supported++;
   assert.equal(message,'');
   assert.equal(compileProposal(plan.batch).length,3);
  }else{
   assert.match(message,/Keep the protections and redundancy/);
   assert.throws(()=>compileProposal(plan.batch),/UNSUPPORTED_TASK/);
  }
 }
 assert.equal(supported,2);
 const advanced={...shop(),balance:'least-connections-member',waf:true,useGit:true,url:'https://example.org/team/store'};
 const findings=applicationLiveLimits(advanced,applicationPlan(advanced),{rollback:false,route:false,tx:{change_report:{decision:'BLOCK'}}}).join(' ');
 for(const text of ['custom load balancing','security attachments','Git review','rollback is unverified','route is unconfirmed','blocking findings'])
  assert.ok(findings.includes(text));
 const d=draft(inventory(sampleConfig)[0]);
 d.members[0].address='192.0.2.33';
 const imported=applicationLiveLimits(d,applicationPlan(d)).join(' ');
 assert.match(imported,/adding members to an existing pool/);
 assert.doesNotMatch(imported,/health monitor|HTTP listener|multiple backends/);
});
async function inspect(mode,base,change,target,flow){
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8'),ctx);
 await ctx.onmessage({data:{mode,base,change,target,network:'',strict:true,flow}});
 if(['linux','win32'].includes(process.platform)&&existsSync(nativePath)){
  const request={operation:'verify',mode:'transaction',base,change,target,strict:true,flow};
  const cli=spawnSync(nativePath,['review','-'],{input:JSON.stringify(request),timeout:20000,windowsHide:true});
  assert.ok([0,1,2].includes(cli.status));
  assert.deepEqual(JSON.parse(cli.stdout),structuredClone(ctx.result));
 }
 return ctx.result;
}
test('multiple backends and traffic tests reach the actual strict WASM rollback gate',async()=>{
 for(const extra of [{},{tls:true,port:'443'},{balance:'least-connections-member',monitor:'http'}]){
  const plan=applicationPlan({...shop(),...extra});
  const result=await assess(plan,emptyBase,inspect);
  assert.equal(result.ready,true);
  assert.equal(result.tx.flow.after.member_count,2);
  assert.ok(result.tx.generated_rollback.script.startsWith('delete ltm virtual /Common/shop-vs'));
  assert.equal(plan.typed,false);
 }
});
test('custom health paths and shared pool impacts require review',async()=>{
 const plan=applicationPlan({...shop(),monitor:'custom HTTP',healthPath:'/status'});
 assert.match(plan.batch,/GET \/status HTTP/);
 const result=await assess(plan,emptyBase,inspect);
 assert.equal(result.ready,false);
 assert.match(result.tx.flow.after.warnings[0],/application responds/);
 assert.throws(()=>applicationPlan({...shop(),monitor:'custom HTTP',healthPath:'/a"\\n'}));
 const app={...inventory(sampleConfig)[0],shared:2},d=draft(app);
 d.members[0].address='192.0.2.33';
 assert.equal((await assess(applicationPlan(d),sampleConfig,inspect)).ready,false);
});
test('import, compare and append a backend while restoring the original member list',async()=>{
 const [app]=inventory(sampleConfig);
 assert.equal(app.members.length,2);
 assert.equal(app.editable,true);
 assert.deepEqual(compareApps([app],inventory(sampleConfig.replace('192.0.2.10','192.0.2.11')))[0].fields,['vip']);
 const d=draft(app);d.members[0].address='192.0.2.33';
 const plan=applicationPlan(d);
 assert.equal(plan.typed,false);
 const result=await assess(plan,sampleConfig,inspect);
 assert.ok(result.ready);
 assert.equal(result.tx.flow.after.member_count,3);
 assert.match(result.tx.generated_rollback.script,/members replace-all-with.*shop-a.*shop-b/);
});
test('no approval for partial security plans, unsafe backends, drift or substituted evidence',async()=>{
 const full=shop();
 const plan=applicationPlan({...full,waf:true});
 const result=await assess(plan,emptyBase,inspect);
 assert.ok(!result.ready&&result.rollback&&plan.intents.length===1);
 const single=applicationPlan({...full,members:full.members.slice(0,1),monitor:'none',kind:'TCP'});
 assert.ok(single.typed);
 assert.equal((await assess(single,emptyBase,inspect)).ready,false);
 assert.equal((await assess(plan,sampleConfig,inspect)).ready,false);
 assert.equal((await assess(single,emptyBase,async()=>result.tx)).rollback,false);
});
test('reject duplicate addresses, injection and credential-bearing repository URLs',()=>{
 for(const change of [{name:'a\nshell'},{members:[]},{members:[{address:'192.0.2.10',port:'80'}]},
  {members:[...shop().members,...shop().members]},{balance:'random; list'},{tls:true,profile:'/Common/p\n'},
  {useGit:true,url:'https://user:key@example.com/team/test'},{strategy:'Single device',targets:'host'}])
  assert.throws(()=>applicationPlan({...shop(),...change}));
});
test('inventory never displays raw secrets or invents live status',()=>{
 const all=inventory('# comment\n'+sampleConfig+'sys global-settings { description "not ltm virtual { }" }\n'+
  'ltm virtual /Common/other { description "hello (private)" pool /Common/shop-pool }\n');
 assert.equal(all.length,2);assert.equal(all[0].shared,2);assert.equal(all[0].editable,false);
 assert.doesNotMatch(JSON.stringify(all),/private|healthy/i);
 assert.throws(()=>inventory(sampleConfig+'{'));
 assert.throws(()=>inventory(sampleConfig+sampleConfig));
});
