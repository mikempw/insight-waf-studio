// Run only in the isolated namespace created by rc88-policy-container.sh.
import assert from 'node:assert/strict';
import {existsSync,mkdirSync,readFileSync,writeFileSync,chmodSync,chownSync,statSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {createHash,generateKeyPairSync} from 'node:crypto';
import {setup} from './rc64-disposition-fixture.mjs';
const config='/etc/insight-studio',file=config+'/disposition.json';
assert.ok(process.cwd()==='/tmp/lab'&&existsSync('/.dockerenv')&&process.getuid()===0);
for(const path of [config,'/home/node']){
 assert.ok(readFileSync('/proc/mounts','utf8').includes(' '+path+' tmpfs '));
}
chmodSync(config,0o755);
chownSync("/home/node",1000,1000);chmodSync("/home/node",0o700);
const sha=v=>createHash('sha256').update(v).digest('hex');
const base='/home/node/.local/state/insight-studio';
const {db,archive:{trust}}=setup({after(){}});
const targets=[1,2].map(id=>({id,host:'192.0.2.'+id,mac:'02:00:00:00:00:0'+id,
 name:'lab'+id,modules:id===1?'asm,ltm':'apm,ltm',running:sha('base'+id)}));
for(const dir of ['rehearsal','rc57-incidents']){
 const path=base+'/'+dir;
 mkdirSync(path,{recursive:true});
 const dest=path+'/rc50.sqlite';
 db.prepare('VACUUM INTO ?').run(dest);
 chownSync(path,1000,1000);chmodSync(path,0o700);
 chownSync(dest,1000,1000);chmodSync(dest,0o600);
}
const manifest=JSON.stringify({targets,archive:sha(readFileSync(base+'/rc57-incidents/rc50.sqlite'))});
const location=base+'/rc57-incidents/expectations.json';
writeFileSync(location,manifest,{mode:0o600});chownSync(location,1000,1000);
const roles=Object.fromEntries(['observer','reviewer','disposition','broker','coordinator'].map(k=>
 [k,generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'der'}).toString('base64')]));
const policy={inventory:sha(manifest),journalDigest:trust.journalDigest,pair:trust.pair,...roles};
const install=(p,pin=sha(JSON.stringify(p)))=>spawnSync(process.execPath,
 ['scripts/rc88-install-policy.mjs','1000','1000',pin],{input:JSON.stringify(p),encoding:'utf8'});
assert.equal(install({...policy,inventory:'f'.repeat(64)}).status,2);
assert.equal(install(policy,'0'.repeat(64)).status,2);
assert.equal(existsSync(file),false);
const run=install(policy);
assert.equal(run.status,1,run.stderr);
assert.match(run.stdout,/installed and matched/);
assert.equal(statSync(file).mode&0o777,0o444);
assert.equal(install(policy).status,2);
assert.equal(readFileSync(file,'utf8'),JSON.stringify(policy));
console.log('Synthetic first install matched both owner checks. Wrong controller, wrong pin and overwrite denied.');
