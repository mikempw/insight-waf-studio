import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,writeFileSync,existsSync} from 'node:fs';
import {execFileSync} from 'node:child_process';
import {prepare,strategies,rollout} from '../public/change-wizard.mjs';
import {review} from '../review-plan.mjs';

test('signed plan binds scope, commands and fresh baseline, with separate author and reviewer',t=>{
 const dir=mkdtempSync('/dev/shm/studio-test-')+'/';
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const put=(name,data)=>{writeFileSync(dir+name,data);return dir+name};
 const identity=id=>({id,public_key:JSON.parse(execFileSync('offline/bin/linux-x86_64/bigip-offline',['new-review-key',dir+id])).public_key});
 const trust=put('trust',JSON.stringify({author:identity('author'),reviewer:identity('reviewer')}));
 const plan={schema:'studio/change-plan-v2',status:'UNVERIFIED',rollbackRequired:true,mode:'Offline only',
   strategy:strategies[0],targets:['lab'],rollout:rollout(strategies[0],['lab']),repository:null,deploymentEnabled:false,
   ...prepare([{module:'ltm',task:'Node connection limit',object:'/Common/n',value:'11'}])};
 const baseline='ltm node /Common/n {\n address 192.0.2.1\n connection-limit 10\n}\n';
 const path=put('plan',JSON.stringify(plan,null,2));
 const args=[path,put('base',baseline),put('current',baseline),trust];
 const submitted=dir+'submitted',decided=dir+'decided';
 assert.equal(review(['submit',...args,'-',dir+'author',submitted]).state,'SUBMITTED');
 assert.throws(()=>review(['approve',...args,submitted,dir+'author',decided]));
 assert.ok(!existsSync(decided));
 assert.equal(review(['approve',...args,submitted,dir+'reviewer',decided]).state,'APPROVED');
 const verify=()=>review(['verify',...args,decided]);
 assert.equal(verify().deploymentEnabled,false);
 put('current',baseline.replace('10','12'));assert.throws(verify,/drift/);
 const post=()=>review(['postchange',...args,decided]);
 assert.throws(post,/Post-change/);
 put('current',baseline.replace('10','11'));
 assert.equal(post().state,'MODEL_MATCH');
 put('current',baseline);
 plan.targets=['other'];put('plan',JSON.stringify(plan,null,2));assert.throws(verify,/rejected/);
 plan.changes[0].command+=' extra';put('plan',JSON.stringify(plan,null,2));assert.throws(verify,/mismatch/);
});
