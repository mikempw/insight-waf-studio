import {test} from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {mkdtempSync,rmSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {catalog,contract,gitSettings,prepare,providers,provision,rollout} from '../public/change-wizard.mjs';
import {receipt,reviewLink} from '../customer-git.mjs';

const edit=(task,object,value,extra={})=>({module:'ltm',task,object:'/Common/'+object,value,...extra});
const node=edit('Create node','new','192.0.2.7');
const pool=edit('Create pool','pool','/Common/new',{port:'8080'});
const virtual=edit('Virtual server pool','shop','/Common/pool');
test('order prerequisites before use, roll back consumers first',()=>{
 const p=prepare([virtual,pool,node]);
 assert.deepEqual(p.holds,[]);
 assert.deepEqual(p.changes.map(x=>x.task),[node.task,pool.task,virtual.task]);
 assert.deepEqual(p.rollbackOrder,p.changes.map(x=>x.key).reverse());
 assert.match(p.changes[1].command,/new:8080/);
 assert.ok(prepare([node,node]).holds.length);
 assert.ok(prepare([pool,{...node,requires:p.changes[1].key}]).holds.length);
 assert.ok(prepare([{...virtual,requires:'gone'}]).holds.length);
 for(const port of ['0','65536','22;','/'])assert.throws(()=>prepare([{...pool,port}]));
 for(const value of ['127.1','1.2.3.256','1.2.3.4;'])assert.throws(()=>prepare([{...node,value}]));
});
test('provisioning never promotes an unsupported task',()=>{
 for(const [module,,...tasks] of [...catalog,['dos','Discovered','Configuration change']]){
   for(const task of tasks){
     const adapter=contract(module,task);
     assert.deepEqual(adapter.qualifiedVersions,[]);
     assert.equal(adapter.apply,false);
     if(!adapter.modelTargets.length){
       for(const level of ['none','nominal']){
         const inventory=provision('sys provision '+module+' { level '+level+' }');
         assert.ok(prepare([node,{module,task,object:'draft',value:'intent'}],inventory).holds.length);
       }
     }
   }
 }
 assert.ok(prepare([node],provision('sys provision ltm { level none }')).holds.length);
});
const settings=(provider='GitHub',directory='plans')=>gitSettings(provider,'https://git.example/team/config','main',directory,'One reviewer','Credential helper');
test('provider review links and safe paths',()=>{
 for(const provider of providers)assert.equal(!!reviewLink(settings(provider),'studio/test'),provider!=='Other Git');
 for(const dir of ['../x','.git','a//b','a.lock','x:branch','/absolute'])assert.throws(()=>settings('GitHub',dir));
});
test('Git receipts isolate the index, reject drift and omit all free text',t=>{
 const cwd=mkdtempSync(join(tmpdir(),'studio-receipt-'));
 t.after(()=>rmSync(cwd,{recursive:true,force:true}));
 const git=(...args)=>execFileSync('git',args,{cwd,encoding:'utf8'}).trim();
 git('init','-q','-b','main');git('config','user.name','Fixture');git('config','user.email','test@example.invalid');
 git('commit','-qm','start','--allow-empty');git('remote','add','origin',settings().url);
 git('update-ref','refs/remotes/origin/main','HEAD');
 writeFileSync(join(cwd,'private'),'private content');git('add','private');
 const raw=JSON.stringify({schema:'studio/change-plan-v2',rollbackRequired:true,repository:settings(),notes:'sensitive text'});
 const {base}=receipt('inspect',raw,cwd);
 assert.throws(()=>receipt('commit',raw,cwd,'old'),/Base changed/);
 const {id}=receipt('commit',raw,cwd,base);
 assert.equal(git('ls-tree','-r','--name-only',id),'plans/receipt.json');
 assert.equal(git('diff','--cached','--name-only'),'private');
 const data=git('show',id+':plans/receipt.json');
 assert.ok(!data.includes('sensitive'));assert.equal(JSON.parse(data).rollbackReference,base);
 assert.throws(()=>receipt('commit',raw,cwd,base));
});

import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
test('bundled Rust WASM replays mixed VLAN, node, pool and TLS virtual changes',async()=>{
 const tls={module:'ssl',task:'Create TLS virtual server',object:'/Common/shop2',value:'/Common/pool',
   address:'198.51.100.20',port:'443',profile:'/Common/clientssl'};
 const vlan={module:'net',task:'Create tagged VLAN',object:'/Common/internal',value:'201'};
 for(const bad of [{...tls,profile:'bad; quit'},{...tls,address:'::1'},{...vlan,value:'4095'}])
   assert.throws(()=>prepare([bad]));
 const plan=prepare([tls,vlan,pool,node]);
 assert.deepEqual(plan.holds,[]);
 const change=plan.changes.map(x=>x.command).join('\n');
 let result;
 const context={TextEncoder,TextDecoder,atob,postMessage:r=>result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),context);
 const data={mode:7,strict:true,base:readFileSync('offline/examples/bigip.conf','utf8'),change,target:'17.5.1.6',network:''};
 await context.onmessage({data});
 assert.equal(result.status,'PASS',JSON.stringify(result.findings));
 assert.equal(result.rollback_gate.verified,true);
 assert.equal(result.generated_rollback.matches_baseline,true);
 assert.match(result.generated_rollback.script,/delete ltm virtual[^]*delete ltm pool[^]*delete ltm node/);
 await context.onmessage({data:{...data,change:change+'\nmodify ltm virtual /Common/missing pool /Common/pool'}});
 assert.notEqual(result.status,'PASS');
});

import {requestFor,openReview} from '../git-review.mjs';
test('provider review requests pin credentials, reject redirects and verify provider IDs',async()=>{
 const digest='a'.repeat(64),head='studio/'+digest.slice(0,20);
 for(const [provider,path,origin,id] of [
   ['GitHub','github.com/team/repo','https://api.github.com','number'],
   ['GitHub Enterprise','github.internal/team/repo','https://github.internal','number'],
   ['GitLab','git.example/team/sub/repo','https://git.example','iid'],
   ['Azure DevOps','dev.azure.com/org/project/_git/repo','https://dev.azure.com','pullRequestId'],
   ['Bitbucket','bitbucket.org/team/repo','https://api.bitbucket.org','id']
 ]){
   const repo={provider,url:'https://'+path,branch:'main'};
   const env={STUDIO_REVIEW_API_ORIGIN:origin,STUDIO_REVIEW_TOKEN:'fixture-only'};
   const base='b'.repeat(40),commit='c'.repeat(40),refs={head,digest,base,id:commit};
   let calls=0;
   const send=async(api,options)=>{
     calls++;assert.equal(new URL(api).origin,origin);
     assert.equal(options.redirect,'error');assert.equal(options.method,'POST');
     assert.ok(options.body.includes(head)&&options.body.includes('main')&&!options.body.includes(env.STUDIO_REVIEW_TOKEN));
     return {status:201,json:async()=>({[id]:7,head:{ref:head,sha:commit},base:{ref:'main',sha:base},
       source_branch:head,target_branch:'main',sha:commit,
       sourceRefName:'refs/heads/'+head,targetRefName:'refs/heads/main',
       lastMergeSourceCommit:{commitId:commit},lastMergeTargetCommit:{commitId:base},
       source:{branch:{name:head},commit:{hash:commit}},destination:{branch:{name:'main'},commit:{hash:base}}})};
   };
   await assert.rejects(openReview(repo,{head,digest},env,send),/exact base/);
   await assert.rejects(openReview(repo,refs,{...env,STUDIO_REVIEW_API_ORIGIN:'https://other.example'},send));
   assert.equal(calls,0);
   assert.equal((await openReview(repo,refs,env,send)).reviewId,7);
   await assert.rejects(openReview(repo,refs,env,async()=>({status:302})));
   await assert.rejects(openReview(repo,refs,env,async()=>({status:201,json:async()=>({})})));
 }
 assert.throws(()=>requestFor(settings('Other Git'),head,digest));
});

test('target sequencing never enables execution and rejects ambiguous scopes',()=>{
 assert.throws(()=>rollout('Canary',['one']));
 assert.throws(()=>rollout('HA group',['one','two']));
 assert.throws(()=>rollout('Single device',[]));
 assert.throws(()=>rollout('Rolling fleet',['one','ONE']));
 const plan=rollout('Canary',['one','two','three']);
 assert.equal(plan.waves[0].stage,'Canary');
 assert.deepEqual(plan.recovery,['three','two','one']);
 assert.equal(plan.execute,false);
});
