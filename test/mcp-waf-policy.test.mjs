// Synthetic iControl + the authenticated Studio HTTP-to-MCP adapter. No
// production tool exists for publication or attachment of a WAF policy.
import test from 'node:test';
import assert from 'node:assert/strict';
import {fork,spawnSync} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import {once} from 'node:events';
import {existsSync,mkdtempSync,readFileSync,rmSync,writeFileSync} from 'node:fs';
import {createServer} from 'node:http';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {runInNewContext} from 'node:vm';
import {runAction} from '../lib/action-tools.mjs';
import {nativePath} from '../lib/plan-runtime.mjs';
import {compileProposal} from '../lib/verified-plan.mjs';
import {changes} from '../public/document.mjs';
import {compile,defaults} from '../public/policy.mjs';
import {compare} from '../public/traffic.mjs';
import {declaration,rollback,stages} from './rc29-asm-lab.mjs';

test('WAF preview, request comparison and checkpoint inverse stay scoped and never authorize a write',async t=>{
 const dir=mkdtempSync(join(tmpdir(),'studio-waf-preview-'));
 const operator=randomBytes(32).toString('hex'),token=randomBytes(32).toString('hex');
 const login=join(dir,'operator.token');
 writeFileSync(login,operator,{mode:0o600});
 writeFileSync(join(dir,'device.token'),token,{mode:0o600});
 const listener=createServer().listen(0,'127.0.0.1');
 await once(listener,'listening');
 const port=String(listener.address().port),origin='http://127.0.0.1:'+port;
 await new Promise(resolve=>listener.close(resolve));
 // The fixture only accepts reads and inline exports. An import or upload
 // would fail its assertions before any external socket could be opened.
 const child=fork(new URL('./mcp-device-actions.test.mjs',import.meta.url),['--fixture'],{
  execArgv:[],stdio:['ignore','pipe','inherit','ipc'],env:{BIND:'127.0.0.1',PORT:port,TOKEN_FILE:login,
   STUDIO_DATA:dir,ALLOW_INACTIVE_UPDATE:'yes',ALLOW_INACTIVE_CREATE:'yes'}});
 t.after(async()=>{
  if(child.exitCode===null&&child.signalCode===null){
   const done=once(child,'exit');child.kill();await done;
  }
  rmSync(dir,{recursive:true,force:true,maxRetries:3});
 });
 await Promise.race([once(child.stdout,'data'),once(child,'exit').then(()=>assert.fail('Controller exited'))]);
 let session;
 async function api(op,body={},expected=200){
  const r=await fetch(origin+'/api/'+op,{method:'POST',redirect:'error',
   headers:{origin,'content-type':'application/json',...(session?{'x-studio-session':session}:{authorization:'Bearer '+operator})},
   body:JSON.stringify(body)});
  const result=await r.json();
  assert.equal(r.status,expected,op);
  for(const s of [operator,token,session].filter(Boolean))assert.ok(!JSON.stringify(result).includes(s));
  if(op.endsWith('-preview')&&expected===200){
   assert.match(result.writeHold,/disabled/);
   for(const field of ['ticket','until','verified'])assert.equal(Object.hasOwn(result,field),false);
  }
  return result;
 }
 session=(await api('session')).session;
 const {id}=await api('bigip/connect',{host:'192.0.2.8',token});
 const ref={id,policy:'policy-qa'};
 const {raw,original}=await api('bigip/export',{...ref,format:'json'});
 const baseline=JSON.parse(raw);
 const draft=compile({...defaults(),mode:'blocking',paths:['/shop']});
 draft.policy.urls[0].isAllowed=false;
 const create={policy:{...draft.policy,name:'checkout'}};
 const created=await api('bigip/create-preview',{id,raw:JSON.stringify(create)});
 assert.deepEqual(JSON.parse(created.preview),create);
 const edit=await api('bigip/update-preview',{...ref,original,raw:JSON.stringify(draft)});
 assert.deepEqual(JSON.parse(edit.before),baseline);
 assert.deepEqual(JSON.parse(edit.preview),draft);
 assert.equal(edit.count,changes(baseline.policy,draft.policy).length);
 const request=JSON.stringify([{method:'POST',protocol:'https',path:'/shop'}]);
 const newRule=compare(edit.before,edit.preview,request);
 assert.equal(newRule.newBlocks,1);
 assert.match(newRule.scope,/No signature or live device verdict/);
 assert.equal(compare(edit.preview,edit.before,request).lostBlocks,1);
 for(const field of ['virtualServers','manualVirtualServers']){
  const attached=p=>JSON.stringify({policy:{...p.policy,[field]:['/Common/shop']}});
  await api('bigip/create-preview',{id,raw:attached(create)},400);
  await api('bigip/update-preview',{...ref,original,raw:attached(draft)},400);
 }
 const update=await api('bigip/update-preview',{...ref,original,raw:JSON.stringify(compile({...defaults(),mode:'blocking'}))});
 const {versions:[{id:version}]}=await api('bigip/checkpoint',ref);
 const ready=once(child,'message');
 child.send('drift');
 assert.equal((await ready)[0],'ready');
 await api('bigip/update-preview',{...ref,version,raw},400);
 const undo=await api('bigip/update-preview',{...ref,version});
 assert.equal(undo.restore,true);
 assert.equal(undo.hash,update.previous);
 assert.equal(undo.previous,update.hash);
 assert.deepEqual(JSON.parse(undo.before),JSON.parse(update.preview));
 assert.deepEqual(JSON.parse(undo.preview),baseline);
 for(const op of ['create-inactive','update-inactive']){
  const denied=await api('bigip/'+op,{...ref,raw,version,confirm:baseline.policy.name,ticket:'synthetic'},400);
  assert.match(denied.error,/writes disabled/i);
 }
 for(const op of ['create-inactive','update-inactive','attach','publish'])
  await assert.rejects(runAction('bigip/'+op,ref,()=>assert.fail('A write reached the connector')),/Unsupported BIG-IP operation/);
 assert.equal((await api('bigip/history',ref)).versions.length,1);
 await api('logout');
});

test('strict WAF attachment and dependency-ordered inverse agree in native Rust and WASM',
 {skip:!existsSync(nativePath)&&'Requires the native review engine'},async()=>{
 const worker={atob,TextEncoder,TextDecoder,postMessage:r=>worker.result=structuredClone(r)};
 runInNewContext(readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8'),worker);
 const base='sys global-settings { hostname lab.example.invalid }\n',target='17.5.1.6';
 const noProfile=declaration.replace(' /Common/websecurity { context all }','');
 assert.notEqual(noProfile,declaration);
 for(const [change,commands,code] of [
  [declaration,rollback,null],
  [noProfile,rollback,'ASM_WEBSECURITY'],
  [declaration,rollback.slice(0,-1),'ROLLBACK_INCOMPLETE'],
  [declaration,[...rollback.slice(0,-2),...rollback.slice(-2).reverse()],'TRANSACTION'],
  [declaration,[...rollback,rollback.at(-1)],'TRANSACTION']
 ]){
  const undo=commands.join('\n');
  const input=JSON.stringify({operation:'verify',mode:'merge',base,target,change,strict:true,rollback:undo});
  const r=spawnSync(nativePath,['review','-'],{input,encoding:'utf8',env:{},timeout:10000,windowsHide:true});
  assert.ifError(r.error);
  assert.equal(r.status,code?1:0);
  worker.result=null;
  await worker.onmessage({data:{mode:9,strict:true,base,network:'',change,target:target+'\n'+undo}});
  const tx=worker.result;
  assert.deepEqual(JSON.parse(r.stdout),tx);
  assert.equal(tx.status,code?'FAIL':'PASS');
  assert.equal(tx.rollback_gate.verified,!code);
  assert.equal(tx.native_verified,false);
  assert.ok(!tx.applied);
  if(code)assert.ok(tx.findings.some(f=>f.code===code));
  else assert.equal(tx.manual_rollback.matches_baseline,true);
 }
 assert.throws(()=>compileProposal(stages.join('\n')),/UNSUPPORTED_TASK/);
});
