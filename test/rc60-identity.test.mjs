import {test} from 'node:test';
import assert from 'node:assert/strict';
import {copyFileSync,existsSync,mkdtempSync,renameSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {randomBytes} from 'node:crypto';
import {accessControl,absoluteSecretPath} from '../access.mjs';
import {openAudit} from '../audit.mjs';

const secret=()=>randomBytes(32).toString('hex');
function temp(t){
  const dir=mkdtempSync(tmpdir()+'/rc60-');
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  return dir;
}
function setup(t,mode){
  const dir=temp(t),token=secret(),key=secret(),path=dir+'/token';
  const env={STUDIO_AUTH_FILE:dir+'/accounts',AUDIT_KEY_FILE:dir+'/audit'};
  const cfg={mode,origin:'https://studio.invalid',accounts:{Alice:{role:'admin'}}};
  if(mode==='proxy')cfg.proxySecretFile=path;
  else cfg.accounts.Alice.tokenFile=path;
  writeFileSync(path,token);writeFileSync(env.AUDIT_KEY_FILE,key);
  const save=()=>writeFileSync(env.STUDIO_AUTH_FILE,JSON.stringify(cfg));
  save();
  const access=accessControl(env);
  const req={headers:mode==='proxy'?{'x-studio-user':'Alice','x-studio-proxy-secret':token}:{authorization:'Bearer '+token}};
  const session={...access.identify(req)};
  access.setCookie({setHeader(_,value){req.headers.cookie=value.split(';')[0]}},session,1);
  assert.ok(access.bound(req,session));
  return {env,cfg,req,session,access,path,token,key,save};
}

for(const mode of ['named','proxy']){
  test(mode+' role removal revokes authorization, even if later restored',t=>{
    const {cfg,req,session,access,save}=setup(t,mode);
    cfg.accounts.Alice.role='analyst';save();
    assert.equal(access.current(session),false);
    assert.ok(!access.identify(req));
    cfg.accounts.Alice.role='admin';save();
    assert.equal(access.bound(req,session),false);
    assert.ok(access.identify(req));
    delete cfg.accounts.Alice;save();
    assert.ok(!access.identify(req));
  });
  test(mode+' rotation requires new login and rejects colliding credentials',t=>{
    const {access,req,session,path,key}=setup(t,mode);
    const next=secret();
    writeFileSync(path,next);
    if(mode==='proxy')req.headers['x-studio-proxy-secret']=next;
    else req.headers.authorization='Bearer '+next;
    assert.equal(access.bound(req,session),false);
    assert.ok(access.identify(req));
    writeFileSync(path,key);
    assert.throws(()=>access.identify(req),/separate/);
  });
}
test('case aliases cannot split a single account into multiple identities',t=>{
  const {env,cfg,access,session,save}=setup(t,'proxy');
  cfg.accounts.alice={role:'operator'};save();
  assert.equal(access.current(session),false);
  assert.throws(()=>accessControl(env),/ignoring case/);
});
test('startup lab credential rotation revokes existing sessions',t=>{
  const dir=temp(t),path=dir+'/token',token=secret();
  writeFileSync(path,token);
  const a=accessControl({TOKEN_FILE:path});
  const req={headers:{authorization:'Bearer '+token}},s=a.identify(req);
  assert.ok(a.current(s));
  writeFileSync(path,secret());
  assert.ok(!a.current(s));
  assert.ok(!a.identify(req));
});
test('independent audit head rejects rollback to an older valid chain',t=>{
  const dir=temp(t),env={AUDIT_ANCHOR_FILE:dir+'/independent'};
  assert.throws(()=>openAudit(dir,env),/existing database/);
  assert.equal(existsSync(dir+'/audit.sqlite'),false);
  let a=openAudit(dir,{});
  a.record(null,'state','denied','1');a.close();
  copyFileSync(dir+'/audit.sqlite',dir+'/backup');
  a=openAudit(dir,{});
  a.record(null,'state','denied','2');
  writeFileSync(env.AUDIT_ANCHOR_FILE,JSON.stringify(a.report().head));a.close();
  a=openAudit(dir,env);
  a.record(null,'state','denied','3');
  assert.equal(a.report().total,3);a.close();
  copyFileSync(dir+'/backup',dir+'/audit.sqlite');
  assert.throws(()=>openAudit(dir,env),/trusted anchor/);
});
for(const file of ['writer.sqlite','audit.key']){
  test('loss of '+file+' fails closed while running',t=>{
    const dir=temp(t),a=openAudit(dir,{});
    try{
      try{renameSync(dir+'/'+file,dir+'/old')}
      catch(e){
        // Windows SQLite holds the file open without delete sharing.
        if(process.platform!=='win32'||file!=='writer.sqlite'||e.code!=='EBUSY')throw e;
        assert.throws(()=>openAudit(dir,{}),/busy/);
        assert.equal(a.healthy(),true);
        return;
      }
      writeFileSync(dir+'/'+file,secret());
      assert.equal(a.healthy(),false);
      assert.throws(()=>a.record(null,'state','denied','1'),/unavailable/);
    }finally{a.close()}
  });
}

test('credential paths are absolute and use the host platform',()=>{
 assert.equal(absoluteSecretPath('keys/operator.token'),false);
 assert.equal(absoluteSecretPath('C:relative'),false);
 assert.equal(absoluteSecretPath('C:/keys/token'),process.platform==='win32');
 assert.equal(absoluteSecretPath('/run/secrets/key'),process.platform!=='win32');
});
