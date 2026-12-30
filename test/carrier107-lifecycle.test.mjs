import {hash} from '../lib/live-verify.mjs';
import {cgnat107} from '../lib/cgnat107-inventory.mjs';
import {carrierTarget,carrierScope,fileTarget107,combinedTarget} from './module106-grant.mjs';
import {detachedLifecycleProgram,detachedLifecycleScope} from './detached107-lifecycle.mjs';
import {spawnSync} from 'node:child_process';
import assert from 'node:assert/strict';
import test from 'node:test';

const references=['asm','apm'].map((m,i)=>({
 name:'F5BIGIP'+(i+1),modules:m+',ltm',target:hash('ve'+i),boot:hash('boot'+i),point:hash('pt'+i),
 saved:hash('saved'+i),running:hash('run'+i),config:hash('cfg'+i)
}));
for(const [i,r] of references.entries())for(const family of ['lsn','napt']){
 test(r.name+' '+family+' cannot reuse a provisioning or original-profile permit',()=>{
  const step=family+'-lifecycle',side=String(i+1),digest=detachedLifecycleScope(family);
  const ref={...r,disposableCopy:true,modules:'cgnat,ltm',boot:hash('b'),point:hash('p'),config:hash('c')};
  const grant={scope:'workflow94',deploymentEnabled:false,disposableCopies:false,references,
   moduleTrial:ref,wizardFixture:carrierScope(side,step,ref,digest)};
  assert.deepEqual(carrierTarget(grant,side,step,digest),ref);
  for(const other of [fileTarget107,combinedTarget])assert.throws(()=>other(grant,side,step,digest));
  for(const alt of ['carrier-restore','carrier-provision',family==='lsn'?'napt-lifecycle':'lsn-lifecycle'])
   assert.throws(()=>carrierTarget(grant,side,alt,digest));
  for(const edits of [{modules:r.modules},{disposableCopy:false},{modules:'cgnat,ltm,pem'}])
   assert.throws(()=>detachedLifecycleProgram({...ref,...edits},family));
  const script=detachedLifecycleProgram(ref,family),form=cgnat107(family);
  assert.equal(Buffer.from(script.match(/^payload=(.*)$/m)[1],'base64').toString(),form.merge);
  assert.ok(script.includes("remove='"+form.undo+"'"));
  assert.ok(script.includes('cgnat_projection levels'));
  assert.doesNotMatch(script,/save sys config|modify sys provision/);
  if(process.platform==='linux')assert.equal(spawnSync('bash',['-n'],{input:script}).status,0);
 });
}
