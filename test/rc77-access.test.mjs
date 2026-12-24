import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,writeFileSync} from 'node:fs';
import {randomBytes} from 'node:crypto';
import {tmpdir} from 'node:os';
import {accessControl} from '../access.mjs';

const secret=()=>randomBytes(32).toString('hex');
function setup(t,mode){
 const dir=mkdtempSync(tmpdir()+'/rc77-');
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const env={STUDIO_AUTH_FILE:dir+'/accounts',AUDIT_KEY_FILE:dir+'/audit'};
 const cfg={mode,origin:'https://studio.invalid',accounts:{Admin:{role:'admin'},Author:{role:'operator'}}};
 const tokens={Admin:secret(),Author:secret(),proxy:secret()};
 for(const [key,value] of Object.entries(tokens))writeFileSync(dir+'/'+key,value);
 writeFileSync(env.AUDIT_KEY_FILE,secret());
 if(mode==='proxy')cfg.proxySecretFile=dir+'/proxy';
 else for(const user of Object.keys(cfg.accounts))cfg.accounts[user].tokenFile=dir+'/'+user;
 const save=()=>writeFileSync(env.STUDIO_AUTH_FILE,JSON.stringify(cfg));
 save();
 const access=accessControl(env);
 const login=(user='Admin')=>access.identify({headers:mode==='proxy'?
  {'x-studio-user':user,'x-studio-proxy-secret':tokens.proxy}:{authorization:'Bearer '+tokens[user]}});
 return {cfg,save,access,login,dir,tokens,env};
}
for(const mode of ['proxy','named']){
 test(mode+' revocation invalidates every existing reviewer session without affecting the author',t=>{
  const {cfg,save,access,login}=setup(t,mode);
  const first=login(),second={...login()},author=login('Author');
  cfg.accounts.Admin.role='analyst';save();
  assert.equal(access.current(first),false);
  cfg.accounts.Admin.role='admin';save();
  assert.equal(access.current(second),false);
  assert.ok(access.current(author));
  assert.ok(access.current(login()));
 });
 test(mode+' observing removal at login prevents dormant reviewer sessions reviving',t=>{
  const {cfg,save,access,login}=setup(t,mode);
  const admin=login(),entry=cfg.accounts.Admin;
  delete cfg.accounts.Admin;save();
  assert.ok(!login());
  cfg.accounts.Admin=entry;save();
  assert.equal(access.current(admin),false);
  assert.ok(access.current(login()));
 });
 test(mode+' observed token rotation and rollback require reauthentication',t=>{
  const {dir,tokens,access,login}=setup(t,mode);
  const admin=login(),key=mode==='proxy'?'proxy':'Admin';
  writeFileSync(dir+'/'+key,secret());
  assert.ok(!login());
  writeFileSync(dir+'/'+key,tokens[key]);
  assert.equal(access.current(admin),false);
  assert.ok(access.current(login()));
 });
 test(mode+' credential collision revokes active sessions before another login',t=>{
  const {env,tokens,access,login}=setup(t,mode);
  const admin=login();
  writeFileSync(env.AUDIT_KEY_FILE,mode==='proxy'?tokens.proxy:tokens.Admin);
  assert.equal(access.current(admin),false);
  assert.throws(()=>login(),/separate/);
 });
}

test('an unrelated request observes a revoked reviewer and never elevates the author',t=>{
 const {cfg,save,access,login}=setup(t,'named');
 const reviewer=login(),author=login('Author');
 cfg.accounts.Admin.role='analyst';save();
 assert.ok(access.current(author));
 cfg.accounts.Admin.role='admin';save();
 assert.equal(access.current(reviewer),false);
 cfg.accounts.Author.role='admin';save();
 assert.equal(access.current(author),false);
 assert.ok(!login('Author'));
});

test('invalid authorization data expires dormant sessions across the roster',t=>{
 const {save,access,login,env}=setup(t,'proxy');
 const author=login('Author'),admin=login();
 writeFileSync(env.STUDIO_AUTH_FILE,'{');
 assert.equal(access.current(author),false);
 save();
 assert.equal(access.current(admin),false);
 assert.ok(access.current(login()));
});
