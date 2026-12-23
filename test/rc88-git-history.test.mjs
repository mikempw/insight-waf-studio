import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {mkdirSync,mkdtempSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';
import {receipt} from '../customer-git.mjs';

// Real Git objects in a disposable local checkout. No fetch, push or API calls.
function fixture(t){
 const cwd=mkdtempSync(join(tmpdir(),'studio-rc88-history-'));
 t.after(()=>rmSync(cwd,{recursive:true,force:true}));
 const git=(...args)=>execFileSync('git',args,{cwd,encoding:'utf8',stdio:'pipe'}).trim();
 const url='https://example.invalid/team/config',tracking='refs/remotes/origin/main';
 git('init','-q','-b','main');
 git('config','user.name','Local fixture');
 git('config','user.email','fixture@example.invalid');
 git('config','commit.gpgsign','false');
 git('commit','--allow-empty','-qm','base');
 git('remote','add','origin',url);
 const point=id=>git('update-ref',tracking,id);
 point('HEAD');
 const plan=revision=>JSON.stringify({schema:'studio/change-plan-v2',rollbackRequired:true,revision,
  repository:{provider:'Other Git',url,branch:'main',directory:'plans',approval:'Two reviewers',authentication:'CI identity'}});
 const {id,base,head,digest}=receipt('commit',plan(1),cwd,git('rev-parse','HEAD'));
 const moved=git('commit-tree',base+'^{tree}','-p',base,'-m','base moved');
 const run=(action,...args)=>receipt(action,plan(2),cwd,...args);
 const verify=expected=>receipt('verify',plan(1),cwd,base,expected);
 const info=join(cwd,'.git','info');
 mkdirSync(info,{recursive:true});
 const graft=join(info,'grafts');
 return {cwd,git,base,id,head,digest,moved,point,run,verify,graft,plan};
}

function override(t,key,value){
 const old=process.env[key];
 process.env[key]=value;
 t.after(()=>{if(old===undefined)delete process.env[key];else process.env[key]=old});
}

test('a local graft cannot disguise a stale integration parent or authorize the next receipt',t=>{
 const {git,base,id,moved,point,run,graft}=fixture(t);
 const stale=git('commit-tree',id+'^{tree}','-p',moved,'-p',id,'-m','stale merge');
 point(stale);
 const {head}=run('inspect');
 writeFileSync(graft,[stale,base,id].join(' ')+'\n');
 for(const action of ['history','commit'])assert.throws(()=>run(action,stale),/integration base/);
 assert.equal(git('branch','--list',head),'');
});

test('an inherited graft path cannot change the rollback parent of the proposed review branch',t=>{
 const {git,base,id,head,digest,moved,verify,cwd}=fixture(t);
 const stale=git('commit-tree',id+'^{tree}','-p',moved,'-m','Record Studio review digest '+digest);
 git('update-ref','refs/heads/'+head,stale,id);
 const custom=join(cwd,'local-grafts');
 writeFileSync(custom,stale+' '+base+'\n');
 override(t,'GIT_GRAFT_FILE',custom);
 assert.throws(()=>verify(stale),/integration base/);
});

test('an unrelated graft does not hide a genuine receipt or distort the stored integration history',t=>{
 const {git,base,id,point,run,graft}=fixture(t);
 const tip=git('commit-tree',id+'^{tree}','-p',id,'-m','unrelated revision');
 point(tip);
 writeFileSync(graft,tip+'\n');
 assert.deepEqual(run('inspect').history,[id]);
 const {receipts}=run('history',tip);
 assert.equal(receipts.length,1);
 assert.equal(receipts[0].id,id);
 assert.equal(receipts[0].rollbackReference,base);
});

test('an inherited shallow-file override cannot suppress the checkout history boundary',t=>{
 const {cwd,base,id,run,verify}=fixture(t);
 writeFileSync(join(cwd,'.git','shallow'),base+'\n');
 override(t,'GIT_SHALLOW_FILE','');
 assert.throws(()=>run('history',base),/complete history/);
 assert.throws(()=>run('commit',base),/complete history/);
 assert.throws(()=>verify(id),/complete history/);
});
test('a transient object store cannot strand the rollback branch outside the checkout',t=>{
 const {cwd,base,run,git}=fixture(t);
 const {head}=run('inspect');
 const store=join(cwd,'temporary-store');
 mkdirSync(store);
 override(t,'GIT_OBJECT_DIRECTORY',store);
 override(t,'GIT_ALTERNATE_OBJECT_DIRECTORIES',join(cwd,'.git','objects'));
 assert.throws(()=>run('commit',base),/repository overrides/);
 assert.equal(git('branch','--list',head),'');
});

test('another checkout of the same origin cannot mask tracking branch drift',t=>{
 const local=fixture(t),other=fixture(t);
 local.point(local.moved);
 override(t,'GIT_DIR',join(other.cwd,'.git'));
 override(t,'GIT_WORK_TREE',local.cwd);
 assert.throws(()=>local.run('history',other.base),/repository overrides/);
});

test('a metadata directory is never accepted as the checkout root',t=>{
 const {cwd,plan}=fixture(t);
 const metadata=join(cwd,'.git');
 assert.throws(()=>receipt('inspect',plan(2),metadata),/checkout root/);
});

test('linked worktrees still discover their shared refs from the checkout',t=>{
 const {cwd,git,base,head,verify,id,plan}=fixture(t);
 const linked=join(cwd,'linked');
 git('worktree','add','--detach',linked,'HEAD');
 assert.equal(receipt('inspect',plan(1),linked).head,head);
 assert.deepEqual(receipt('verify',plan(1),linked,base,id),verify(id));
});
