import {test} from 'node:test';
import assert from 'node:assert/strict';
import {connector,profile,resolveHost} from '../connections.mjs';

test('management endpoint and trust validation',async()=>{
  assert.equal(profile({host:'https://BIG-IP.example.test:443/'}).host,'big-ip.example.test');
  assert.equal(profile({host:'192.0.2.3',tlsName:'lab.example.test'}).tlsName,'lab.example.test');
  for(const host of ['http://example.test','bigip:8000','x@y','example.test/path','..','device#test','device?redirect']){
    assert.throws(()=>profile({host}));
  }
  assert.throws(()=>profile({host:'example.test',ca:'-----BEGIN PRIVATE KEY-----'}));
  for(const address of ['127.0.0.1','169.254.169.254','0.0.0.0','100.100.100.200','::1']){
    await assert.rejects(resolveHost('test.example',async()=>({address})));
  }
});

function fixture(send){
  let saved=[];
  const c=connector({read:()=>saved,write:v=>saved=v,resolve:async()=> '192.0.2.1',send});
  return {c,saved:()=>saved,run:(op,b,owner='first')=>c.action(op,b,owner,()=>true)};
}
const address={host:'lab.example.test',token:'device-secret'};
test('failed connections never save a profile',async()=>{
  const f=fixture(async()=>{throw Object.assign(Error('sensitive upstream error'),{code:'CERT_HAS_EXPIRED'})});
  await assert.rejects(f.run('connect',address),/Certificate verification/);
  assert.equal(f.saved().length,0);
});
test('pagination never follows external links, and export requires a listed policy',async()=>{
  const calls=[];
  const f=fixture(async(p,ip,path,token,body)=>{
    calls.push(path);
    assert.equal(token,address.token);
    if(path.includes('$skip=0'))return {items:[{name:'first',id:'a'}],nextLink:'https://untrusted.invalid/'};
    if(path.includes('$skip=1'))return {items:[{name:'second',id:'b'}]};
    assert.equal(path,'/mgmt/tm/asm/tasks/export-policy');
    assert.equal(body.policyReference.link,'https://localhost/mgmt/tm/asm/policies/b');
    assert.equal(body.format,'json');
    return {id:'task-1',status:'COMPLETED',result:{file:'{"policy":{"name":"second"}}'}};
  });
  const {id,rows}=await f.run('connect',address);
  assert.equal(rows.length,2);
  await assert.rejects(f.run('export',{id,policy:'unlisted',format:'xml'}));
  await assert.rejects(f.run('export',{id,policy:'b',format:'json'},'second'));
  assert.equal(calls.length,2);
  const {raw}=await f.run('export',{id,policy:'b',format:'json'});
  assert.equal(JSON.parse(raw).policy.name,'second');
  assert(!JSON.stringify(f.saved()).includes('device-secret'));
  f.c.logout('first');
  assert.equal(f.c.summaries('first')[0].connected,false);
  await assert.rejects(f.run('list',{id}),/Reconnect/);
  await f.run('connect',{id,token:address.token,host:'different.example.test'});
  assert.equal(f.saved().length,1);
  await f.run('forget',{id});
  assert.equal(f.saved().length,0);
});

import {restrictedResolver} from '../connections.mjs';
test('restricted sources check both hostname and destination before login',async()=>{
  const entries=[{host:'lab.example.test',addresses:['192.0.2.88']}];
  const resolve=restrictedResolver(entries,async()=> '192.0.2.88');
  assert.equal(await resolve('lab.example.test'),'192.0.2.88');
  await assert.rejects(resolve('192.0.2.88'));
  await assert.rejects(restrictedResolver(entries,async()=> '192.0.2.89')('lab.example.test'));
  assert.throws(()=>restrictedResolver([]));
  assert.throws(()=>restrictedResolver([...entries,...entries]));
});

test('signature review checks ownership, export digest, stable metadata and bounded complete pages',async()=>{
  const cve='CVE-2025-12345',raw='{"policy":{"name":"orders"}}';
  const original=(await import('../fleet.mjs')).sha(raw);
  let issue='',read=0;
  const f=fixture(async(p,ip,path,token,body)=>{
    if(path.startsWith('/mgmt/tm/asm/policies?'))return {items:[{id:'a',name:'orders'}]};
    if(path==='/mgmt/tm/asm/tasks/export-policy')return {id:'task-1',status:'COMPLETED',file:raw};
    assert.equal(body,undefined);
    if(path==='/mgmt/tm/asm/policies/a')return {id:'a',name:'orders',generation:issue==='changed'?++read:1};
    if(path==='/mgmt/tm/asm/signatures?$top=100&$skip=0')return {totalItems:issue==='overflow'?20001:2,
      items:[{signatureId:1,cve}],nextLink:'https://example.test/'};
    if(path==='/mgmt/tm/asm/signatures?$top=100&$skip=1')return {totalItems:2,items:issue==='partial'?[]:[{signatureId:2}]};
    assert.equal(path,'/mgmt/tm/asm/policies/a/signatures?$top=100&$skip=0');
    return {totalItems:1,items:[{signatureId:1,enabled:true}]};
  });
  const {id}=await f.run('connect',address);
  const run=(hash=original,owner='first')=>f.c.action('coverage',{id,policy:'a',original:hash},owner,
    ()=>issue!=='expired',{cves:[cve]});
  await assert.rejects(run(),/export/);
  await f.run('export',{id,policy:'a',format:'json'});
  await assert.rejects(run('stale'),/export/);await assert.rejects(run(original,'second'),/Reconnect/);
  const result=await run();assert.equal(result.count,1);assert.equal(result.total,2);
  for(issue of ['overflow','partial','changed','expired'])await assert.rejects(run(),/20,000|Incomplete|changed|expired/);
});

test('certificate confirmation is single-use and bound to owner, endpoint, resolved address and lifetime',async t=>{
  t.mock.timers.enable({apis:['Date'],now:1000});
  let ip='192.0.2.1',inDate=true,logins=0;
  const c=connector({read:()=>[],write:()=>assert.fail(),resolve:async()=>ip,
    inspect:async()=>({info:{fingerprint:'AA',trusted:false},inDate,pem:'public certificate'}),
    send:async()=>{logins++;throw Error('denied')}});
  const run=(op,b,owner='one')=>c.action(op,b,owner,()=>true);
  const host=address.host;
  const ticket=async()=>({ticket:(await run('probe',{host})).ticket,fingerprint:'AA'});
  const first=await ticket();
  await assert.rejects(run('connect',{...address,trust:first},'other'),/confirmation/);
  await assert.rejects(run('connect',{...address,trust:first,host:'other.test'}),/confirmation/);
  const moved=await ticket();ip='192.0.2.2';
  await assert.rejects(run('connect',{...address,trust:moved}),/confirmation/);
  const expired=await ticket();t.mock.timers.tick(120001);
  await assert.rejects(run('connect',{...address,trust:expired}),/confirmation/);
  const old=await ticket();c.logout('one');
  await assert.rejects(run('connect',{...address,trust:old}),/confirmation/);
  const stale=await ticket();await ticket();
  await assert.rejects(run('connect',{...address,trust:stale}),/confirmation/);
  assert.equal(logins,0);
  const trust=await ticket();
  await assert.rejects(run('connect',{...address,trust}),/denied/);
  await assert.rejects(run('connect',{...address,trust}),/confirmation/);
  assert.equal(logins,1);
  inDate=false;
  assert.equal((await run('probe',{host})).ticket,undefined);
});

test('diagnostics separate DNS, TCP, TLS, sign-in and WAF failures and omit upstream details',async()=>{
  const {host}=address;
  let requests=0;
  for(const [step,code,hint] of [['host','ENOTFOUND',/DNS/],['tcp','ETIMEDOUT',/compose.wsl-host.yaml/],
    ['tcp','ECONNREFUSED',/refused/],['tls','ETIMEDOUT',/TLS/],['tls','ERR_SSL_WRONG_VERSION_NUMBER',/TLS/],
    ['auth','ABORT_ERR',/sign-in/],['policies','ABORT_ERR',/management request/]]){
    const fail=()=>{throw Object.assign(Error('secret error'),{step,code})};
    const c=connector({read:()=>[],write:()=>assert.fail(),resolve:step==='host'?fail:async()=>'192.0.2.1',inspect:fail,
      send:async()=>{requests++;fail()}});
    const login=step==='auth'||step==='policies';
    const input=step==='auth'?{host,user:'reader',password:'secret'}:step==='policies'?address:{host};
    await assert.rejects(c.action(login?'connect':'probe',input,'owner',()=>true),
      e=>e.step===step&&hint.test(e.message)&&!e.message.includes('secret'));
  }
  assert.equal(requests,2);
});

test('a confirmed unprovisioned ASM permits inspection only, never policy work',async()=>{
 const requests=[];
 const f=fixture(async(p,ip,path)=>{
  requests.push(path);
  if(path.startsWith('/mgmt/tm/asm/policies?'))throw Object.assign(Error('HTTP 400'),{policyUnavailable:true});
  assert.equal(path,'/mgmt/tm/sys/provision/asm');
  return {name:'asm',level:'none'};
 });
 const {id,rows,waf}=await f.run('connect',address);
 assert.equal(waf,'unprovisioned');
 assert.deepEqual(rows,[]);
 assert.equal(f.c.summaries('first')[0].waf,waf);
 assert.deepEqual(await f.run('list',{id}),{rows,waf});
 for(const op of ['export','coverage','history','checkpoint','create-preview','update-preview'])
  await assert.rejects(f.run(op,{id}),/ASM is not provisioned/);
 assert.equal(requests.length,2);
 await f.run('disconnect',{id});
 assert.equal(f.c.summaries('first')[0].waf,undefined);
});
test('denied, broken and ambiguous policy inventory never imply unprovisioned ASM',async()=>{
 for(const status of [null,{name:'asm',level:'nominal'},{name:'apm',level:'none'},{}]){
  let probes=0;
  const f=fixture(async(p,ip,path)=>{
   if(path.startsWith('/mgmt/tm/asm/policies?'))throw Object.assign(Error('Unable to list'),{policyUnavailable:!!status});
   probes++;
   return status;
  });
  await assert.rejects(f.run('connect',address),/Unable to list/);
  assert.equal(probes,status?1:0);
  assert.deepEqual(f.saved(),[]);
 }
});
