import test from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {mkdtempSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {receipt} from '../customer-git.mjs';
import {openReview} from '../git-review.mjs';

function checkout(t){
 const cwd=mkdtempSync(join(tmpdir(),'studio-rc69-'));
 t.after(()=>rmSync(cwd,{recursive:true,force:true}));
 const git=(...args)=>execFileSync('git',args,{cwd,encoding:'utf8'}).trim();
 const url='https://example.invalid/config/project',ref='refs/remotes/origin/main';
 git('init','-q','-b','main');
 git('config','user.name','Fixture');git('config','user.email','qa@example.invalid');
 git('config','commit.gpgsign','false');
 git('commit','-qm','base','--allow-empty');
 git('remote','add','origin',url);
 git('update-ref',ref,'HEAD');
 const raw=JSON.stringify({schema:'studio/change-plan-v2',rollbackRequired:true,
  repository:{provider:'Other Git',url,branch:'main',directory:'plans',approval:'Two reviewers',authentication:'CI identity'}});
 const run=(action,...args)=>receipt(action,raw,cwd,...args);
 const {base}=run('inspect');
 const {id,head,digest}=run('commit',base);
 const history=tip=>{git('update-ref',ref,tip);return run('history',tip)};
 const merge=(first,second)=>git('commit-tree',id+'^{tree}','-p',first,'-p',second,'-m','merge');
 return {cwd,git,run,base,id,head,digest,history,merge};
}

test('first-parent history preserves an unchanged review and rejects stale integration bases',t=>{
 const {git,base,id,history,merge}=checkout(t);
 const integrated=merge(base,id);
 const [record]=history(integrated).receipts;
 assert.equal(record.id,id);
 assert.equal(record.integrationCommit,integrated);
 assert.equal(record.rollbackReference,base);
 const moved=git('commit-tree',base+'^{tree}','-p',base,'-m','intervening update');
 const stale=merge(moved,id);
 // A default path-limited log follows the side branch and hides the changed base.
 assert.equal(git('log','--format=%H',stale,'--','plans/receipt.json'),id);
 assert.throws(()=>history(stale),/integration base/);
 const other=git('commit-tree',id+'^{tree}','-p',moved,'-m','other');
 assert.throws(()=>history(merge(base,other)),/reviewed receipt/);
});

test('review and history include changed gitlinks even with ignoreSubmodules set',t=>{
 const {git,run,base,id,head,digest,history}=checkout(t);
 git('config','diff.ignoreSubmodules','all');
 git('read-tree',id);
 git('update-index','--add','--cacheinfo','160000',base,'other');
 const mixed=git('commit-tree',git('write-tree'),'-p',base,'-m','Record Studio review digest '+digest);
 git('update-ref','refs/heads/'+head,mixed,id);
 assert.throws(()=>run('verify',base,mixed),/Unexpected branch content/);
 assert.throws(()=>history(mixed),/Unexpected branch content/);
});

test('a shallow boundary cannot make incomplete receipt history look complete',t=>{
 const {cwd,base,id,history}=checkout(t);
 writeFileSync(join(cwd,'.git','shallow'),base+'\n');
 assert.throws(()=>history(id),/complete history/);
});

test('provider acknowledgements reject conflicting review state and supplied identities',async()=>{
 const digest='a'.repeat(64),head='studio/'+digest.slice(0,20),base='b'.repeat(40),id='c'.repeat(40);
 const refs={head,base,id,digest};
 const gh={number:1,head:{ref:head,sha:id,repo:{full_name:'Team/Repo'}},base:{ref:'main',sha:base},state:'open'};
 const gl={iid:1,source_branch:head,target_branch:'main',sha:id,state:'opened',
  diff_refs:{head_sha:id,start_sha:base,base_sha:base},source_project_id:9,target_project_id:9};
 for(const [provider,origin,path,valid,patches] of [
  ['GitHub','api.github.com','github.com/team/repo.git',gh,[{state:'closed'},{head:{...gh.head,repo:null}}]],
  ['GitHub Enterprise','git.invalid','git.invalid/team/repo',gh,[{base:{...gh.base,repo:{full_name:'wrong/repo'}}}]],
  ['GitLab','git.invalid','git.invalid/team/repo',gl,[{state:'merged'},{source_project_id:7},
    ...['head_sha','base_sha','start_sha'].map(field=>({diff_refs:{...gl.diff_refs,[field]:'d'.repeat(40)}}))]],
  ['Azure DevOps','dev.azure.com','dev.azure.com/org/project/_git/repo',{pullRequestId:1,status:'active',
   sourceRefName:'refs/heads/'+head,targetRefName:'refs/heads/main',lastMergeSourceCommit:{commitId:id},
   lastMergeTargetCommit:{commitId:base}},[{status:'abandoned'}]],
  ['Bitbucket','api.bitbucket.org','bitbucket.org/team/repo',{id:1,state:'OPEN',source:{branch:{name:head},commit:{hash:id}},
   destination:{branch:{name:'main'},commit:{hash:base}}},[{state:'DECLINED'},
    {source:{branch:{name:head},commit:{hash:id},repository:{full_name:'team/other'}}}]]
 ]){
  const verify=record=>openReview({provider,url:'https://'+path,branch:'main'},refs,
   {STUDIO_REVIEW_API_ORIGIN:'https://'+origin,STUDIO_REVIEW_TOKEN:'fixture-only'},
   async()=>({status:201,json:async()=>record}));
  assert.equal((await verify(valid)).deploymentEnabled,false);
  for(const patch of patches)await assert.rejects(verify({...valid,...patch}),/unconfirmed/);
 }
});
