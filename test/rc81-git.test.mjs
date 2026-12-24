import test from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {mkdtempSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {receipt} from '../customer-git.mjs';

function fixture(t){
 const cwd=mkdtempSync(join(tmpdir(),'studio-history-'));
 t.after(()=>rmSync(cwd,{recursive:true,force:true}));
 const git=(...args)=>execFileSync('git',args,{cwd,encoding:'utf8'}).trim();
 const url='https://example.invalid/team/config',tracking='refs/remotes/origin/main';
 git('init','-q','-b','main');
 git('config','user.name','Fixture');
 git('config','user.email','fixture@example.invalid');
 git('config','commit.gpgsign','false');
 git('commit','--allow-empty','-qm','initial');
 git('remote','add','origin',url);
 const point=id=>git('update-ref',tracking,id);
 point('HEAD');
 const plan=revision=>JSON.stringify({schema:'studio/change-plan-v2',rollbackRequired:true,revision,
   repository:{provider:'Other Git',url,branch:'main',directory:'plans',approval:'Two reviewers',authentication:'CI identity'}});
 const {id,base}=receipt('commit',plan(1),cwd,git('rev-parse','HEAD'));
 const run=(action,...args)=>receipt(action,plan(2),cwd,...args);
 return {cwd,git,id,base,point,run};
}

test('stale rollback reference cannot be carried into a new receipt even if history was skipped',t=>{
 const {git,id,base,point,run}=fixture(t);
 const changed=git('commit-tree',base+'^{tree}','-p',base,'-m','base moved');
 const stale=git('commit-tree',id+'^{tree}','-p',changed,'-p',id,'-m','stale merge');
 point(stale);
 const {head}=run('inspect');
 assert.throws(()=>run('history',stale),/integration base/);
 assert.throws(()=>run('commit',stale),/integration base/);
 assert.equal(git('branch','--list',head),'');
});

test('deletion of a receipt must be investigated before another branch is created',t=>{
 const {git,id,base,point,run}=fixture(t);
 const deleted=git('commit-tree',base+'^{tree}','-p',id,'-m','remove receipt');
 point(deleted);
 assert.throws(()=>run('commit',deleted),/Missing or unsafe receipt/);
});

test('ordinary changes after a valid receipt remain reviewable, but later shallow history blocks verification',t=>{
 const {cwd,git,id,point,run}=fixture(t);
 const tip=git('commit-tree',id+'^{tree}','-p',id,'-m','unrelated commit');
 point(tip);
 const next=run('commit',tip);
 assert.equal(run('verify',tip,next.id).rollbackReference,tip);
 writeFileSync(join(cwd,'.git','shallow'),id+'\n');
 for(const action of ['verify','publish','review'])
  assert.throws(()=>run(action,tip,next.id),/complete history/);
});

test('a malformed receipt cannot leak its text to library callers',t=>{
 const {cwd,git,id,point,run}=fixture(t);
 git('checkout','-q','--detach',id);
 writeFileSync(join(cwd,'plans','receipt.json'),'private-fixture-value');
 git('commit','-qam','malformed receipt');
 point('HEAD');
 const {base}=run('inspect');
 for(const action of ['history','commit'])
  assert.throws(()=>run(action,base),{message:'Unexpected receipt content.'});
});

test('invalid plan JSON reports no plan excerpts',()=>{
 assert.throws(()=>receipt('inspect','private-fixture-value'),{message:'Invalid Studio plan JSON.'});
});
