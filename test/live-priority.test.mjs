import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {spawnSync} from 'node:child_process';
import {input,settings,sample,run} from '../scripts/studio-live.mjs';
import {guestProgram,ledger,localServer,request,serveLocal,shape} from '../lib/live-priority.mjs';
import {pairedProfiles,qualification,productReport} from '../lib/live-qualification.mjs';
import observations from '../evidence/live-1.0.json' with {type:'json'};

test('paired evidence requires retention across sessions, verified restoration and automatic rollback',()=>{
 const approved=pairedProfiles(observations);
 assert.equal(Object.keys(approved).length,2);
 for(const rows of [[],observations.slice(1),observations.toReversed(),[observations[0],observations[0]]])
  assert.throws(()=>pairedProfiles(rows));
 for(const mutate of [r=>r.phases.pop(),r=>r.productionApproved=true,r=>r.retained='A'.repeat(16),
  r=>r.samples.splice(1,1),r=>r.cleanup=false,r=>r.replayRejected=false,r=>r.offline.wrongInverse='PASS']){
  const bad=structuredClone(observations);
  mutate(bad[1]);assert.throws(()=>pairedProfiles(bad));
 }
 const r=productReport();
 assert.equal(r.targetAuthorized,false);
 assert.deepEqual(r.scope.qualifiedOperations.length,Number(r.productionReady));
 if(process.platform==='linux'&&process.arch==='x64'){
  assert.equal(qualification().ready,true);
  assert.equal(r.productionReady,true);
 }
});
test('only the exact reviewed operation is callable and the traffic warning must be accepted',async()=>{
 const id='e'.repeat(64);
 assert.deepEqual(input(['review']),request('review'));
 assert.deepEqual(input(['deploy',id,'--accept-priority-shift']),request('deploy',id));
 assert.deepEqual(input(['rollback',id]),request('rollback',id));
 for(const args of [[],['deploy',id],['review',id],['rollback','abc'],['deploy',id,'--force'],['apply',id]])
  assert.throws(()=>input(args));
 const call=localServer({});
 await assert.rejects(call({jsonrpc:'2.0',id:1,method:'tools/call',params:request('review')}),/INITIALIZE/);
 for(const args of [{command:'write'},{receipt:id},{target:id}]){
  await assert.rejects(serveLocal({name:'studio_priority_review',arguments:args},{}),/INVALID_TOOL|INCOMPLETE/);
 }
});
test('journal consumes each receipt once and fences pending or retained changes across restarts',()=>{
 const db=new DatabaseSync(':memory:');
 try{
  const a=ledger(db),plan={target:'first'};
  const id=a.issue(plan),stale=a.issue(plan);
  a.move(id,'REVIEWED','DISPATCHING');
  const b=ledger(db);
  assert.throws(()=>b.issue(plan),/PENDING/);
  assert.throws(()=>b.move(stale,'REVIEWED','DISPATCHING'),/CONSUMED/);
  assert.throws(()=>b.move(id,'REVIEWED','DISPATCHING'),/CONSUMED/);
  b.move(id,'DISPATCHING','RETAINED');
  assert.throws(()=>b.issue(plan),/PENDING/);
  assert.throws(()=>b.move(id,'RETAINED','RESTORED'),/INVALID_TRANSITION/);
  b.move(id,'RETAINED','RESTORING');b.move(id,'RESTORING','RESTORED');
  assert.throws(()=>b.move(id,'RETAINED','RESTORING'),/CONSUMED/);
  const expired=b.issue(plan);
  db.prepare('UPDATE changes SET created=0 WHERE id=?').run(expired);
  assert.throws(()=>b.move(expired,'REVIEWED','DISPATCHING'),/EXPIRED/);
 }finally{db.close()}
});
test('enrollment refuses embedded credentials and checks the service address and pool link',()=>{
 const cfg={management:'192.0.2.1',service:'192.0.2.2',user:'operator'};
 assert.deepEqual(settings(JSON.stringify(cfg)),cfg);
 for(const patch of [{service:cfg.management},{management:'hostname'},{password:'x'},{user:'--secret'}])
  assert.throws(()=>settings(JSON.stringify({...cfg,...patch})));
 const base='address 192.0.2.3\naddress 192.0.2.4';
 const vip='ltm virtual /Common/qa_vip {\n destination /Common/192.0.2.2:80\n pool /Common/qa_origin\n}';
 const pin=shape(base,vip,cfg.service);
 const recreated=(date,n)=>vip+'\n    creation-time '+date+'\n    last-modified-time '+date+'\n    vs-index '+n;
 assert.equal(shape(base,recreated('2026-12-27:12:00:00',2),cfg.service),
  shape(base,recreated('2026-12-28:12:30:00',3),cfg.service));
 assert.throws(()=>shape(base,vip,cfg.management));
 assert.throws(()=>shape(base,vip.replace('qa_origin','other'),cfg.service));
 assert.notEqual(pin,shape(base+'\nmonitor none',vip,cfg.service));
 assert.throws(()=>shape(base.replace('2.4','2.3'),vip,cfg.service));
});
test('the guest channel has no save, arbitrary or HA verb and keeps an emergency inverse',()=>{
 assert.throws(()=>guestProgram('save'));
 for(const action of ['review','deploy','rollback']){
  const body=guestProgram(action);
  assert.doesNotMatch(body,/save sys config|run sys failover|eval /);
  assert.match(body,/guard_submission && send_line 'submit cli transaction'/);
  assert.match(body,/trap recover EXIT/);
  assert.match(body,/batch "\$change" && batch "\$change" "\$undo"/);
  if(process.platform==='linux')assert.equal(spawnSync('/bin/bash',['-n'],{input:body}).status,0);
 }
});

// Exercise the production response parser on real loopback sockets.
// Only redirect the port so the test does not need a privileged listener.
test('the HTTP probe checks status, one-byte content and completion on a fresh connection',async t=>{
 const http=(await import('node:http')).default;
 const {syncBuiltinESMExports}=await import('node:module');
 const cases=[[200,'A'],[200,'B'],[500,'B'],[200,'Bextra'],[200,''],[200,'X']];
 const ports=new Set();
 const server=http.createServer((req,res)=>{
  ports.add(req.socket.remotePort);
  const [code,body]=cases.shift();res.writeHead(code);res.end(body);
 });
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 const get=http.get;
 t.mock.method(http,'get',(options,callback)=>{
  assert.equal(options.host,'127.0.0.1');assert.equal(options.port,80);
  return get({...options,port:server.address().port},callback);
 });
 syncBuiltinESMExports();
 try{
  for(const expected of 'AB????')assert.equal(await sample('127.0.0.1'),expected);
  assert.equal(ports.size,6);
 }finally{
  t.mock.restoreAll();syncBuiltinESMExports();
  await new Promise(resolve=>server.close(resolve));
 }
});

test('operator initialization requires protected settings and refuses to replace a journal',
 {skip:process.platform!=='linux'||process.arch!=='x64'||process.getuid?.()===0},async t=>{
 const {mkdtempSync,mkdirSync,writeFileSync,chmodSync,rmSync}=await import('node:fs');
 const {syncBuiltinESMExports}=await import('node:module');
 const os=(await import('node:os')).default;
 const homedir=mkdtempSync(os.tmpdir()+'/studio-enrollment-');
 const dir=homedir+'/.insight-studio-live',user=os.userInfo(),mask=process.umask();
 t.mock.method(os,'userInfo',()=>({...user,homedir}));
 syncBuiltinESMExports();
 try{
  mkdirSync(dir,{mode:0o700});
  writeFileSync(dir+'/target.json',JSON.stringify({management:'192.0.2.17',service:'192.0.2.21',user:'operator'}),{mode:0o600});
  writeFileSync(dir+'/known_hosts','192.0.2.17 ssh-ed25519 TEST-ONLY',{mode:0o600});
  chmodSync(dir+'/target.json',0o644);
  await assert.rejects(run(null),/ENROLLMENT/);
  chmodSync(dir+'/target.json',0o600);
  assert.equal((await run(null)).status,'ENROLLED');
  await assert.rejects(run(null),/EEXIST/);
 }finally{
  t.mock.restoreAll();syncBuiltinESMExports();process.umask(mask);
  rmSync(homedir,{recursive:true,force:true});
 }
});
