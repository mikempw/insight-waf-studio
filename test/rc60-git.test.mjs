import test from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync,spawnSync} from 'node:child_process';
import {mkdtempSync,rmSync,writeFileSync,mkdirSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {receipt} from '../customer-git.mjs';
import {openReview} from '../git-review.mjs';

function setup(t){
 const cwd=mkdtempSync(join(tmpdir(),'rc60-git-'));
 t.after(()=>rmSync(cwd,{recursive:true,force:true}));
 const git=(...args)=>execFileSync('git',args,{cwd,encoding:'utf8'}).trim();
 git('init','-q','-b','main');
 git('config','user.name','Fixture');
 git('config','user.email','fixture@example.invalid');
 git('config','commit.gpgsign','false');
 git('commit','--allow-empty','-qm','start');
 const url='https://example.invalid/team/config';
 git('remote','add','origin',url);
 git('update-ref','refs/remotes/origin/main','HEAD');
 const raw=JSON.stringify({schema:'studio/change-plan-v2',rollbackRequired:true,
  repository:{provider:'Other Git',url,branch:'main',directory:'plans',approval:'Two reviewers',authentication:'CI identity'},
  note:'private-note',password:'private-password',deviceExport:'private-export',key:'private-key'});
 const run=(action,...args)=>receipt(action,raw,cwd,...args);
 return {cwd,git,run,raw,base:run('inspect').base};
}

test('real local Git isolates staged contents, verifies pinned refs and reads canonical receipt history',t=>{
 const {cwd,git,run,base}=setup(t);
 writeFileSync(join(cwd,'unrelated'),'private-device');
 git('add','unrelated');
 const {id,digest}=run('commit',base);
 assert.equal(run('verify',base,id).rollbackReference,base);
 assert.equal(git('diff','--cached','--name-only'),'unrelated');
 assert.equal(git('ls-tree','-r','--name-only',id),'plans/receipt.json');
 assert.doesNotMatch(git('show',id),/private-/);
 git('update-ref','refs/remotes/origin/main',id);
 assert.throws(()=>run('verify',base,id),/Base changed/);
 const history=run('history',id);
 assert.deepEqual(history.receipts,[{id,schema:'studio/receipt-v1',digest,
  rollbackReference:base,approval:'Two reviewers',deploymentEnabled:false}]);
});

test('ref movement and exact receipt with a second file both fail before publication',t=>{
 const {git,run,base,cwd}=setup(t);
 const {id,head,digest}=run('commit',base);
 for(const action of ['verify','review','publish'])assert.throws(()=>run(action,base),/exact receipt/);
 git('read-tree',id);
 writeFileSync(join(cwd,'extra'),'secret');
 git('add','extra');
 const forged=git('commit-tree',git('write-tree'),'-p',base,'-m','Record Studio review digest '+digest);
 git('update-ref','refs/heads/'+head,forged,id);
 for(const action of ['verify','review','publish']){
  assert.throws(()=>run(action,base,id),/Review branch changed/);
  assert.throws(()=>run(action,base,forged),/Unexpected branch/);
 }
});

test('refuses an unrelated or sensitive file in the receipt slot and plans inside the checkout',t=>{
 const {git,cwd,run,raw}=setup(t);
 mkdirSync(join(cwd,'plans'));
 const path=join(cwd,'plans','receipt.json');
 writeFileSync(path,raw);
 git('add','plans');
 git('commit','-qm','unrelated');
 git('update-ref','refs/remotes/origin/main','HEAD');
 const base=run('inspect').base;
 assert.throws(()=>run('commit',base),/receipt/);
 assert.throws(()=>run('history',base),/receipt/);
 const cli=fileURLToPath(new URL('../customer-git.mjs',import.meta.url));
 const result=spawnSync(process.execPath,[cli,'inspect',path],{cwd,encoding:'utf8'});
 assert.equal(result.status,1);
 assert.match(result.stderr,/outside/);
 assert.doesNotMatch(result.stderr,/private-/);
});

test('provider fixture must confirm pinned branch identities and available commit IDs',async()=>{
 const digest='a'.repeat(64),head='studio/'+digest.slice(0,20),base='b'.repeat(40),id='c'.repeat(40);
 const refs={head,base,id,digest};
 const github={number:1,head:{ref:head,sha:id},base:{ref:'main',sha:base}};
 for(const [provider,origin,path,record] of [
  ['GitHub','api.github.com','github.com/a/b',github],
  ['GitHub Enterprise','git.invalid','git.invalid/a/b',github],
  ['GitLab','git.invalid','git.invalid/a/b',{iid:1,source_branch:head,target_branch:'main',sha:id}],
  ['Azure DevOps','dev.azure.com','dev.azure.com/org/project/_git/repo',{pullRequestId:1,
   sourceRefName:'refs/heads/'+head,targetRefName:'refs/heads/main',lastMergeSourceCommit:{commitId:id},lastMergeTargetCommit:{commitId:base}}],
  ['Bitbucket','api.bitbucket.org','bitbucket.org/team/repo',{id:1,source:{branch:{name:head},commit:{hash:id}},
   destination:{branch:{name:'main'},commit:{hash:base}}}]
 ]){
  const repo={provider,url:'https://'+path,branch:'main'};
  const env={STUDIO_REVIEW_API_ORIGIN:'https://'+origin,STUDIO_REVIEW_TOKEN:'fixture'};
  const send=async()=>({status:201,json:async()=>record});
  const result=await openReview(repo,refs,env,send);
  assert.equal(result.id,id);
  assert.equal(result.deploymentEnabled,false);
  await assert.rejects(openReview(repo,{...refs,id:'d'.repeat(40)},env,send),/unconfirmed/);
  await assert.rejects(openReview(repo,{...refs,id:'bad'},env,send),/exact base/);
 }
});
