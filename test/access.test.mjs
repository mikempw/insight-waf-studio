import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,writeFileSync,rmSync,readFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {randomBytes} from 'node:crypto';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import http from 'node:http';
import {DatabaseSync} from 'node:sqlite';
import {allowed,accessControl} from '../access.mjs';
import {openAudit} from '../audit.mjs';
import {csv} from '../public/reports.mjs';

const key=()=>randomBytes(32).toString('hex');
function temp(t){
  const path=mkdtempSync(tmpdir()+'/rc8-');
  t.after(()=>rmSync(path,{recursive:true,force:true}));
  return path;
}
test('role checks default deny and reserve administrative and audit operations',()=>{
  for(const role of ['admin','operator','auditor','analyst','bogus']){
    assert(!allowed(role,'sandbox/new-op'));
    assert.equal(allowed(role,'stage'),['admin','operator'].includes(role));
    assert.equal(allowed(role,'audit/report'),['admin','auditor'].includes(role));
    assert.equal(allowed(role,'sandbox/ve-apply'),role==='admin');
    assert.equal(allowed(role,'bigip/connect',{}),role==='admin');
    assert.equal(allowed(role,'bigip/probe',{}),role==='admin');
    assert.equal(allowed(role,'bigip/probe',{id:'saved'}),['admin','operator','analyst'].includes(role));
    assert.equal(allowed(role,'bigip/export'),['admin','analyst','operator'].includes(role));
    assert.equal(allowed(role,'sandbox/guided-emergency'),['admin','operator'].includes(role));
  }
});
test('sealed audit survives restart, supports stable paging and detects edits and truncation',t=>{
  for(const mutate of ["UPDATE events SET event='{}' WHERE seq=1","DELETE FROM events WHERE seq=260"]){
    const dir=temp(t);
    let audit=openAudit(dir,{});
    for(let i=0;i<260;i++)audit.record({user:'reader',role:'auditor'},'state','denied',String(i),{password:'never-store'});
    audit.close();audit=openAudit(dir,{});
    const page=audit.report({days:0});
    assert.equal(page.total,260);assert.equal(page.items.length,250);
    assert.equal(audit.report({before:page.next}).items.length,10);
    assert.equal(audit.report({actor:'other'}).total,0);
    assert(!JSON.stringify(page).includes('never-store'));
    assert(csv(page.items).includes('reader'));
    assert(csv([{actor:'=sample'}]).includes("'=sample"));
    const db=new DatabaseSync(dir+'/audit.sqlite');db.exec(mutate);db.close();
    assert.throws(()=>audit.report({}));
    assert.throws(()=>audit.record(null,'state','success','test'));
    audit.close();assert.throws(()=>openAudit(dir,{}));
  }
});
function setup(t,mode){
  const dir=temp(t),secrets={},accounts={};
  for(const role of ['admin','operator','analyst','auditor']){
    const tokenFile=dir+'/'+role;
    secrets[role]=key();writeFileSync(tokenFile,secrets[role]);
    accounts[role]=mode==='proxy'?{role}:{role,tokenFile};
  }
  const cfg={origin:'https://studio.test',mode,accounts};
  if(mode==='proxy'){
    cfg.proxySecretFile=dir+'/proxy';secrets.proxy=key();
    writeFileSync(cfg.proxySecretFile,secrets.proxy);
  }
  const env={STUDIO_DATA:dir,STUDIO_AUTH_FILE:dir+'/auth.json',AUDIT_KEY_FILE:dir+'/key'};
  writeFileSync(env.AUDIT_KEY_FILE,key());writeFileSync(env.STUDIO_AUTH_FILE,JSON.stringify(cfg));
  return {dir,env,secrets,cfg};
}
test('enterprise configuration rejects duplicate credentials and insecure origins',t=>{
  const {env,dir,cfg}=setup(t,'named');
  writeFileSync(dir+'/auditor',readFileSync(dir+'/admin'));
  assert.throws(()=>accessControl(env),/separate/);
  writeFileSync(env.STUDIO_AUTH_FILE,JSON.stringify({...cfg,origin:'http://studio.test'}));
  assert.throws(()=>accessControl(env),/HTTPS/);
});
async function server(t,mode){
  const setupData=setup(t,mode);
  const probe=http.createServer();
  probe.listen(0,'127.0.0.1');await once(probe,'listening');
  const port=probe.address().port;await new Promise(ok=>probe.close(ok));
  const child=spawn(process.execPath,['server.mjs'],{env:{...setupData.env,BIND:'127.0.0.1',PORT:String(port)},stdio:['ignore','pipe','inherit']});
  t.after(async()=>{if(child.exitCode===null){child.kill();await once(child,'exit')}});
  const log=await Promise.race([once(child.stdout,'data'),once(child,'exit').then(()=>{throw Error('Server exited')})]);
  assert(!String(log).includes('Temporary operator token'));
  function post(op,headers={},body={}){
    return new Promise((resolve,reject)=>{
      const req=http.request({hostname:'127.0.0.1',port,method:'POST',path:'/api/'+op,
        headers:{Host:'studio.test',Origin:setupData.cfg.origin,'Content-Type':'application/json',...headers}},res=>{
          let raw='';res.on('data',chunk=>raw+=chunk);res.on('end',()=>{
            const data=JSON.parse(raw),cookie=res.headers['set-cookie']?.[0];
            resolve({code:res.statusCode,data,cookie,session:{Cookie:cookie?.split(';')[0],'X-Studio-Session':data.session}});
          });
        });
      req.on('error',reject);req.end(JSON.stringify(body));
    });
  }
  return {...setupData,post};
}
test('named credentials need cookie and session proof, preserve role boundaries, support rotation and redact audits',async t=>{
  const {post,secrets,dir}=await server(t,'named');
  const token=role=>({Authorization:'Bearer '+secrets[role]});
  const a=await post('session',token('admin')),b=await post('session',token('analyst')),r=await post('session',token('auditor'));
  assert.match(a.cookie,/Secure; HttpOnly; SameSite=Strict/);
  assert.equal((await post('state',a.session)).data.identity.role,'admin');
  assert.equal((await post('state',token('admin'))).code,401);
  assert.equal((await post('state',{...b.session,Cookie:a.session.Cookie})).code,401);
  assert.equal((await post('state',{...a.session,Origin:'https://wrong.test'})).code,403);
  assert.equal((await post('bigip/probe',b.session,{host:'never-store'})).code,403);
  assert.match((await post('bigip/probe',a.session,{host:'never-store'})).data.error,/approved management inventory/);
  assert.equal((await post('work-stage',b.session,{raw:'never-store'})).code,403);
  assert.equal((await post('bigip/connect',b.session,{password:'never-store'})).code,403);
  assert.equal((await post('audit/report',b.session)).code,403);
  assert.deepEqual((await post('state',r.session)).data.devices,[]);
  assert.equal((await post('save',r.session)).code,403);
  const report=await post('audit/report',r.session,{actor:'analyst'});
  assert.equal(report.code,200);assert.equal(report.data.counts.denied,4);
  assert(!JSON.stringify(report.data).includes('never-store'));
  assert(!JSON.stringify(report.data).includes(secrets.analyst));
  writeFileSync(dir+'/analyst',key());
  assert.equal((await post('state',b.session)).code,401);
  assert.equal((await post('session',token('analyst'))).code,401);
  assert.equal((await post('logout',a.session)).code,200);
  assert.equal((await post('state',a.session)).code,401);
});
test('proxy SSO pins each request to the gateway and mapped identity',async t=>{
  const {post,secrets}=await server(t,'proxy');
  const identity={'X-Studio-Proxy-Secret':secrets.proxy,'X-Studio-User':'operator'};
  assert.equal((await post('session',{'X-Studio-User':'admin'})).code,401);
  assert.equal((await post('session',{...identity,'X-Studio-User':'missing'})).code,401);
  const s=await post('session',identity);
  const headers={...identity,...s.session};
  assert.equal((await post('state',headers)).data.identity.role,'operator');
  assert.equal((await post('state',{...headers,'X-Studio-User':'admin'})).code,401);
  assert.equal((await post('state',s.session)).code,401);
  assert.equal((await post('sandbox/ve-apply',headers)).code,403);
});

test('empty authentication settings fail closed',()=>{
  for(const name of ['STUDIO_AUTH_FILE','TOKEN_FILE','AUDIT_KEY_FILE']){
    assert.throws(()=>accessControl({[name]:''}),/Empty/);
  }
});
test('repeated sign-in rotates only the same account and preserves other operators',async t=>{
  const {post,secrets}=await server(t,'named');
  const login=role=>post('session',{Authorization:'Bearer '+secrets[role]});
  const operator=await login('operator');
  const first=await login('analyst');
  for(let i=0;i<4;i++)assert.equal((await login('analyst')).code,200);
  assert.equal((await post('state',first.session)).code,401);
  assert.equal((await post('state',operator.session)).code,200);
  assert.equal((await login('admin')).code,200);
});
