import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,readFileSync,writeFileSync,chmodSync,linkSync,symlinkSync,statSync,rmSync} from 'node:fs';
import {randomBytes,verify} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {createSigner,loadSigner,createSigners,loadSigners} from '../lib/recovery-custody.mjs';
import {pins} from '../lib/recovery-proof.mjs';

function setup(t){
 const dir=mkdtempSync('/tmp/rc57-');
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 return [dir+'/observer',randomBytes(32),dir+'/reviewer',randomBytes(32),dir];
}
const linux={skip:process.platform!=='linux'};

test('independent encrypted signers reload in a separate process and match pinned keys',linux,t=>{
 const [a,x,b,y]=setup(t);
 const created=createSigners(a,x,b,y);
 const [first,second]=pins({observer:created.observer.publicKey,reviewer:created.reviewer.publicKey});
 assert.notEqual(first,second);
 for(const [path,secret] of [[a,x],[b,y]]){
  assert.equal(statSync(path).mode&0o777,0o600);
  assert.equal(readFileSync(path).includes(secret),false);
 }
 const result=spawnSync(process.execPath,['--input-type=module','-e',`
  import {loadSigners} from '${new URL('../lib/recovery-custody.mjs',import.meta.url).href}';
  import {readFileSync} from 'node:fs';
  const input=readFileSync(0);
  const pair=loadSigners(process.argv[1],input.subarray(0,32),process.argv[2],input.subarray(32));
  console.log(pair.observer.sign('observation'),pair.reviewer.sign('review'));
 `,a,b],{input:Buffer.concat([x,y]),encoding:'utf8',timeout:10000});
 assert.equal(result.status,0,result.stderr);
 const [observation,review]=result.stdout.trim().split(' ').map(s=>Buffer.from(s,'hex'));
 assert.ok(verify(null,Buffer.from('observation'),created.observer.publicKey,observation));
 assert.ok(verify(null,Buffer.from('review'),created.reviewer.publicKey,review));
 assert.equal(verify(null,Buffer.from('review'),created.observer.publicKey,review),false);
});

test('custody rejects reused secrets, malformed inputs, replacement and damaged envelopes',linux,t=>{
 const [a,x,b,y]=setup(t);
 for(const bad of [null,Buffer.alloc(32),Buffer.alloc(31),x.toString('hex')])
  assert.throws(()=>createSigner(a,bad));
 assert.throws(()=>createSigners(a,x,a,y));
 assert.throws(()=>createSigners(a,x,b,Buffer.from(x)));
 const pair=createSigners(a,x,b,y);
 assert.throws(()=>createSigner(a,x));
 assert.throws(()=>loadSigners(a,y,b,x));
 assert.throws(()=>loadSigners(a,x,b,x));
 assert.throws(()=>loadSigner(a,y));
 assert.throws(()=>pair.observer.sign({}));
 const data=readFileSync(a);
 for(const i of [0,30,55,data.length-1]){
  const altered=Buffer.from(data);
  altered[i]^=1;
  writeFileSync(a,altered);
  assert.throws(()=>loadSigner(a,x));
 }
 for(const altered of [data.subarray(1),Buffer.concat([data,Buffer.alloc(1)])]){
  writeFileSync(a,altered);
  assert.throws(()=>loadSigner(a,x));
 }
 writeFileSync(a,data);
 assert.ok(loadSigners(a,x,b,y).observer.publicKey.equals(pair.observer.publicKey));
});

test('signer refuses nonprivate permissions, noncanonical paths and links',linux,t=>{
 const [a,x,b,y,dir]=setup(t);
 assert.throws(()=>createSigner('./relative',x));
 assert.throws(()=>createSigner(dir+'/./observer',x));
 chmodSync(dir,0o750);
 assert.throws(()=>createSigner(a,x));
 chmodSync(dir,0o700);
 createSigner(a,x);
 chmodSync(a,0o640);
 assert.throws(()=>loadSigner(a,x));
 chmodSync(a,0o600);
 chmodSync(dir,0o755);
 assert.throws(()=>loadSigner(a,x));
 chmodSync(dir,0o700);
 symlinkSync(a,b);
 assert.throws(()=>loadSigner(b,x));
 symlinkSync(dir,dir+'/alias');
 assert.throws(()=>loadSigner(dir+'/alias/observer',x));
 assert.throws(()=>createSigner(dir+'/alias/other',y));
 linkSync(a,dir+'/copy');
 assert.throws(()=>loadSigner(a,x));
});

test('signers remain available after the creating controller is killed',linux,t=>{
 const [a,x,b,y]=setup(t);
 const killed=spawnSync(process.execPath,['--input-type=module','-e',`
  import {createSigners} from '${new URL('../lib/recovery-custody.mjs',import.meta.url).href}';
  import {readFileSync,writeSync} from 'node:fs';
  const input=readFileSync(0);
  const pair=createSigners(process.argv[1],input.subarray(0,32),process.argv[2],input.subarray(32));
  writeSync(1,pair.observer.sign('probe')+pair.reviewer.sign('probe'));
  process.kill(process.pid,'SIGKILL');
 `,a,b],{input:Buffer.concat([x,y]),encoding:'utf8',timeout:10000});
 assert.equal(killed.signal,'SIGKILL',killed.stderr);
 const pair=loadSigners(a,x,b,y);
 assert.equal(killed.stdout,pair.observer.sign('probe')+pair.reviewer.sign('probe'));
});
