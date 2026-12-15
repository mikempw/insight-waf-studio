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
