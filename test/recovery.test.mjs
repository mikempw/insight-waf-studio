import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,writeFileSync,rmSync,readFileSync,mkdirSync,readdirSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {randomBytes} from 'node:crypto';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import http from 'node:http';
import {DatabaseSync} from 'node:sqlite';
import {openAudit} from '../audit.mjs';
import {defaults} from '../public/policy.mjs';
import {capture,compare,samplePolicy,example} from '../public/traffic.mjs';

function temp(t){
  const dir=mkdtempSync(tmpdir()+'/studio-recovery-');
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  return dir;
}
test('a lost audit file or sealed head cannot become an empty history',t=>{
  for(const loss of ['file','head']){
    const dir=temp(t),audit=openAudit(dir,{});
    audit.record(null,'session','denied','one');
    audit.close();
    const file=dir+'/audit.sqlite';
    if(loss==='file')rmSync(file);
    else{
      const db=new DatabaseSync(file);
      db.exec('DELETE FROM events; DELETE FROM head');db.close();
    }
    assert.throws(()=>openAudit(dir,{}),/Audit/);
  }
});
test('audit detects an external write before accepting another action',t=>{
  const dir=temp(t),audit=openAudit(dir,{});
  t.after(()=>audit.close());
  audit.record(null,'session','denied','one');
  audit.record(null,'session','denied','two');
  const db=new DatabaseSync(dir+'/audit.sqlite');
  db.exec("UPDATE events SET event='{}' WHERE seq=1");db.close();
  assert.throws(()=>audit.record(null,'session','success','three'),/Audit/);
  assert.equal(audit.healthy(),false);
});
async function launch(t,dir,failure){
  const token=randomBytes(32).toString('hex');
  writeFileSync(dir+'/token',token);
  const probe=http.createServer();
  probe.listen(0,'127.0.0.1');await once(probe,'listening');
  const port=probe.address().port;
  await new Promise(done=>probe.close(done));
  const child=spawn(process.execPath,['server.mjs'],{env:{PORT:String(port),BIND:'127.0.0.1',STUDIO_DATA:dir,TOKEN_FILE:dir+'/token'}});
  const exit=once(child,'exit');
  const stop=async()=>{if(child.exitCode===null&&!child.signalCode)child.kill('SIGKILL');await exit};
  t.after(stop);
  let err='';
  child.stderr.on('data',buf=>err+=buf);
  const started=await Promise.race([once(child.stdout,'data').then(()=>true),exit.then(()=>false)]);
  if(failure){
    assert.equal(started,false);assert.match(err,failure);return;
  }
  assert(started,err);
  const url='http://127.0.0.1:'+port;
  async function api(path,body={},session,status=200){
    const res=await fetch(url+'/api/'+path,{method:'POST',headers:{'Content-Type':'application/json',
      ...(session?{'X-Studio-Session':session}:{Authorization:'Bearer '+token})},body:JSON.stringify(body)});
    const data=await res.json();
    assert.equal(res.status,status,path+' '+(data.error||''));
    return data;
  }
  return {stop,api,health:async()=>(await fetch(url+'/healthz')).status};
}
test('exclusive writer, SIGKILL restart, saved data, session revocation and revision integrity',async t=>{
  const dir=temp(t),a=await launch(t,dir);
  const {session}=await a.api('session');
  const saved=await a.api('save',{draft:defaults()},session);
  await launch(t,dir,/directory busy/);
  assert.equal(await a.health(),200);
  await a.stop();
  const b=await launch(t,dir);
  await b.api('state',{},session,401);
  assert.deepEqual((await b.api('state')).versions,[saved]);
  await b.stop();
  const file=dir+'/studio.json',state=JSON.parse(readFileSync(file));
  state.versions[0].doc.policy.name='unexpected';
  writeFileSync(file,JSON.stringify(state));
  await launch(t,dir,/Studio data integrity failure/);
});
test('failed rename leaves no new revision or temp file and degrades health',async t=>{
  const dir=temp(t),s=await launch(t,dir);
  mkdirSync(dir+'/studio.json');
  await s.api('save',{draft:defaults()},undefined,503);
  assert.equal(await s.health(),503);
  assert.deepEqual((await s.api('state')).versions,[]);
  assert.equal(readdirSync(dir).some(f=>f.startsWith('studio.json.')),false);
  await s.api('save',{draft:defaults()},undefined,503);
});
test('NDJSON blank lines cannot truncate results or hide requests over the limit',()=>{
  const line='{"method":"GET","path":"/"}\n';
  const text=line+'\n'.repeat(2010)+line;
  assert.equal(capture(text).length,2);
  assert.throws(()=>capture(text+line.repeat(1999)),/2,000/);
});
test('indexed replay preserves ambiguous matches, case, protocol, method, wildcard and duplicate actions',()=>{
  function check(change,expected){
    const doc=JSON.parse(samplePolicy(1)),p=doc.policy;
    change(p,p.urls[0]);
    const text=JSON.stringify(doc);
    assert.equal(compare(text,text,example).cases[0].before.result,expected);
  }
  check((p,u)=>p.urls.push({...u}),'Review');
  check((p,u)=>p.urls.push({...u,method:'GET'},{...u,protocol:'http'}),'Block flag');
  check((p,u)=>{u.name='/api/Orders'},'Review');
  check((p,u)=>{u.name='/api/Orders';p.caseInsensitive=true},'Block flag');
  check((p,u)=>{u.name='/api/*';u.type='wildcard'},'Block flag');
  check((p,u)=>p.urls.push({name:'/api/*',type:'wildcard'}),'Block flag');
  check(p=>p['blocking-settings'].violations.push({name:'VIOL_JSON_FORMAT',block:false}),'Review');
  check(p=>p['json-profiles'].push({name:'Orders'}),'Review');
});

test('concurrent saves survive restart without losing revisions',async t=>{
  const dir=temp(t),a=await launch(t,dir);
  const {session}=await a.api('session');
  const saves=await Promise.all(Array.from({length:12},(_,i)=>{
    const draft={...defaults(),name:'fixture'+i};
    return a.api('save',{draft},session);
  }));
  await a.stop();
  const b=await launch(t,dir);
  const state=await b.api('state');
  assert.equal(state.versions.length,12);
  assert.deepEqual(state.versions.map(v=>v.hash).sort(),saves.map(v=>v.hash).sort());
});
