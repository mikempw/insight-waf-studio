import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,rmSync,chmodSync,unlinkSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {initializeEnrollment,readEnrollment,parseEnrollment,privatePaths} from '../lib/controller-store.mjs';
import {sshPath,sshArguments,windows} from '../lib/plan-runtime.mjs';
import {allowed,operation} from '../access.mjs';
const settings={management:'192.0.2.3',service:'192.0.2.4',user:'studio',before:'a'.repeat(64),after:'b'.repeat(64),
 hostKey:'ssh-ed25519 '+Buffer.concat([Buffer.from('0000000b','hex'),Buffer.from('ssh-ed25519'),
  Buffer.from('00000020','hex'),Buffer.alloc(32,77)]).toString('base64')};

test('enrollment is local admin only and accepts just public settings',()=>{
 const action=operation('/api/deployment/enroll');
 assert.ok(allowed('admin',action));
 for(const r of ['operator','analyst','auditor'])assert.equal(allowed(r,action),false);
 for(const patch of [{management:'localhost'},{user:'-F'},{before:'xyz'},{password:'never'},{service:settings.management},
  {hostKey:settings.hostKey+'AAAA'},{hostKey:settings.hostKey.slice(0,-4)},{hostKey:'-----BEGIN PRIVATE KEY-----'},{hostKey:settings.hostKey+'\n* wildcard'},{hostKey:settings.hostKey.replace('ed25519','rsa')}])
   assert.throws(()=>parseEnrollment({...settings,...patch}));
});
test('private enrollment never replaces a journal, even when earlier files disappeared',
 {skip:!windows&&process.getuid()===0},()=>{
 const parent=mkdtempSync(join(tmpdir(),'Studio controller ')),dir=join(parent,'enrollment');
 try{
  initializeEnrollment(settings,dir);
  const enrolled=readEnrollment(dir);
  assert.equal(JSON.parse(enrolled.config).management,settings.management);
  assert.equal(enrolled.hosts,settings.management+' '+settings.hostKey);
  assert.equal(JSON.parse(enrolled.policy).before,settings.before);
  assert.throws(()=>initializeEnrollment(settings,dir));
  assert.throws(()=>privatePaths(dir,['../unexpected']));
  if(!windows){
   chmodSync(join(dir,'target.json'),0o644);
   assert.throws(()=>readEnrollment(dir));
   chmodSync(join(dir,'target.json'),0o600);
  }else{
   const acl=spawnSync('icacls.exe',[join(dir,'target.json'),'/grant','*S-1-1-0:(R)']);
   assert.equal(acl.status,0);
   assert.throws(()=>readEnrollment(dir));
  }
  unlinkSync(join(dir,'live.sqlite'));
  assert.throws(()=>initializeEnrollment(settings,dir));
  assert.throws(()=>readEnrollment(dir));
 }finally{rmSync(parent,{recursive:true,force:true})}
});
test('native OpenSSH preserves the exact pin path and never permits password fallback',()=>{
 const path=join(tmpdir(),'Studio controller','known_hosts');
 const args=sshArguments(settings,path);
 const r=spawnSync(sshPath,['-G',...args],{encoding:'utf8',windowsHide:true});
 assert.equal(r.status,0);
 const lines=r.stdout.replaceAll('\r','').split('\n');
 assert.ok(lines.includes('userknownhostsfile '+path.replaceAll('\\','/')));
 for(const key of ['batchmode yes','stricthostkeychecking true','forwardagent no','clearallforwardings yes'])
  assert.ok(lines.includes(key),key);
 assert.throws(()=>sshArguments(settings,path+' %h'));
});
