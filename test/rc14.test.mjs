import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,rmSync,readFileSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {allowed} from '../access.mjs';
import {outcome} from '../audit.mjs';
import {compile,defaults} from '../public/policy.mjs';
import {sha,workspaceRecord} from '../fleet.mjs';
import {manageInactive,openRevisions} from '../revisions.mjs';

function storage(t){
  const dir=mkdtempSync(tmpdir()+'/studio-versions-');
  writeFileSync(dir+'/audit.key',randomBytes(32).toString('hex'),{mode:0o600});
  const store=openRevisions(dir,{});
  t.after(()=>{store.close();rmSync(dir,{recursive:true,force:true})});
  return {dir,store};
}
function fixture(t){
  const {store}=storage(t);
  const obj=compile(defaults()),name=obj.policy.name,policy='fixed-id';
  obj.policy.enforcementMode='transparent';
  const item={id:policy,name,partition:'Common',fullPath:'/Common/'+name};
  const state={obj,extra:{},uploads:0,imports:0};
  const raw=()=>JSON.stringify(state.obj);
  const session={rows:[item],address:'192.0.2.12',lastExport:{policy,original:sha(raw())}};
  const stats=entries=>({entries:{local:{nestedStats:{entries}}}});
  const ctx={session,saved:{id:'device',host:'ve.test'},refresh:async()=>[item],
    async call(path,body,range){
      if(path.endsWith('/sys/version'))return stats({Version:{description:'17.5.1.6'},Build:{description:state.build||'0.0.25'}});
      if(path.endsWith('/cm/failover-status'))return stats({status:{description:state.role||'ACTIVE'},color:{description:'green'}});
      if(path.endsWith('/cm/sync-status'))return stats({status:{description:'Standalone'},mode:{description:'standalone'}});
      if(path.endsWith('/cm/device-group'))return {items:state.groups||[]};
      if(path.endsWith('/policies/fixed-id'))return {...item,enforcementMode:state.obj.policy.enforcementMode,
        active:false,virtualServers:[],...state.extra};
      if(path.endsWith('/export-policy'))return {status:'COMPLETED',id:'export',file:raw()};
      if(range){
        state.uploads++;state.upload=JSON.parse(body);
        state.afterUpload?.();return {};
      }
      if(path.endsWith('/import-policy/')){
        assert.equal(body.policyReference.link,'https://localhost/mgmt/tm/asm/policies/fixed-id');
        assert.equal(body.name,undefined);
        state.imports++;state.obj=state.upload;
        state.afterImport?.();
        return {status:'COMPLETED',id:'import',warnings:state.warnings};
      }
      assert.fail(path);
    }};
  const change={original:session.lastExport.original,raw:JSON.stringify({policy:{...obj.policy,enforcementMode:'blocking'}})};
  const run=(op,b={})=>manageInactive(ctx,{policy,...b},op,store,'lab-admin');
  const approve=async (args=change)=>({...args,ticket:(await run('update-preview',args)).ticket,confirm:name});
  return {state,ctx,change,run,approve,store};
}

test('all connected revision operations require administrator access',()=>{
  for(const action of ['history','checkpoint','update-preview','update-inactive']){
    for(const role of ['admin','operator','analyst','auditor'])assert.equal(allowed(role,'bigip/'+action),role==='admin');
  }
});
test('version content survives reopening, stays encrypted and rejects tampering or changed scope',t=>{
  const {dir,store}=storage(t);
  const obj=compile(defaults());obj.policy.description='private-fixture-marker';
  const id=store.save('scope',workspaceRecord(JSON.stringify(obj)),'admin','Manual checkpoint');
  assert(!readFileSync(dir+'/revisions.sqlite').includes('private-fixture-marker'));
  const second=openRevisions(dir,{});
  assert.equal(JSON.parse(second.load('scope',id)).policy.description,'private-fixture-marker');
  assert.throws(()=>second.load('other',id));second.close();
  const db=new DatabaseSync(dir+'/revisions.sqlite');
  db.exec("UPDATE versions SET tag=zeroblob(16)");db.close();
  assert.throws(()=>store.load('scope',id),/authenticate/);
});
test('update and restore each save the previous version and do not accept a client-supplied restore body',async t=>{
  const {run,approve,state}=fixture(t);
  const saved=await run('checkpoint');
  assert.equal(state.uploads,0);
  const changed=await run('update-inactive',await approve());
  assert.equal(changed.verified,true);assert.equal(state.obj.policy.enforcementMode,'blocking');
  const version=saved.versions[0].id;
  await assert.rejects(run('update-preview',{version,raw:'{}'}));
  const restore=await approve({version});
  const restored=await run('update-inactive',restore);
  assert.equal(restored.verified,true);assert.equal(state.obj.policy.enforcementMode,'transparent');
  await assert.rejects(run('update-inactive',restore));
  assert.equal(state.imports,2);assert.equal((await run('history')).versions.length,3);
});
test('history is isolated by device and policy identity, including the resolved address',async t=>{
  const {run,ctx}=fixture(t);
  const {versions}=await run('checkpoint');
  ctx.session.address='192.0.2.13';
  assert.deepEqual((await run('history')).versions,[]);
  await assert.rejects(run('update-preview',{version:versions[0].id}),/unavailable/);
  await assert.rejects(run('history',{policy:'different'}));
});
test('active, attached, unverified, HA and unknown builds cannot be replaced',async t=>{
  const {state,approve}=fixture(t);
  for(const extra of [{active:true},{active:undefined},{virtualServers:undefined},{virtualServers:['/Common/app']},
    {manualVirtualServers:['/Common/app']},{partition:'other'},{id:'moved'}]){
    state.extra=extra;await assert.rejects(approve(),/inactive/);
  }
  state.extra={};state.groups=[{type:'sync-failover',autoSync:'disabled'}];
  await assert.rejects(approve());state.groups=[];state.role='STANDBY';await assert.rejects(approve());
  state.role='ACTIVE';state.build='0.0.26';await assert.rejects(approve());
  assert.equal(state.uploads,0);
});
test('reject stale exports, different drafts, renames, no-ops and arbitrary directives',async t=>{
  const {state,approve,change,run}=fixture(t);
  for(const patch of [{},{name:'other'},{virtualServers:['/Common/x']},{$action:'delete'},{fullPath:'/other/a'},
    {template:{$ref:'https://example.org/'}}]){
    await assert.rejects(approve({...change,raw:JSON.stringify({policy:{...state.obj.policy,...patch}})}));
  }
  const plan=await approve();
  const different=JSON.parse(change.raw);different.policy.description='changed';
  await assert.rejects(run('update-inactive',{...plan,raw:JSON.stringify(different)}));
  const stale=await approve();state.obj.policy.description='changed on device';
  await assert.rejects(run('update-inactive',stale),/changed/);
  assert.equal(state.uploads,0);
});
test('expanded exports preserve extra settings and allow only supported changes',async t=>{
  const {state,ctx,approve,run}=fixture(t);
  state.obj.policy.type='security';
  const original=ctx.session.lastExport.original=sha(JSON.stringify(state.obj));
  const candidate=structuredClone(state.obj);
  candidate.policy['blocking-settings'].violations[0].block=false;
  await assert.rejects(approve({original,raw:JSON.stringify({policy:{...candidate.policy,type:undefined}})}));
  const body=await approve({original,raw:JSON.stringify(candidate)});
  assert((await run('update-inactive',body)).verified);
  assert.deepEqual(state.obj,candidate);
});
test('expired, reused and incorrectly confirmed approvals fail before upload',async t=>{
  const {state,approve,run,ctx}=fixture(t);
  const plan=await approve();ctx.session.replacement.until=0;
  await assert.rejects(run('update-inactive',plan));
  const second=await approve();await assert.rejects(run('update-inactive',{...second,confirm:'wrong'}));
  await assert.rejects(run('update-inactive',second));assert.equal(state.uploads,0);
});
test('backup failure, attachment or configuration drift during upload prevent import',async t=>{
  const {state,approve,run,store}=fixture(t);
  const save=store.save;store.save=()=>{throw Error('disk full')};
  await assert.rejects(run('update-inactive',await approve()),/disk full/);
  assert.equal(state.uploads,0);store.save=save;
  state.afterUpload=()=>{state.extra.active=true};
  await assert.rejects(run('update-inactive',await approve()),/inactive/);
  state.extra={};state.afterUpload=()=>{state.obj.policy.description='other writer'};
  await assert.rejects(run('update-inactive',await approve()),/changed/);
  assert.equal(state.imports,0);
});
test('readback drift, changed attachment, warnings or response loss are partial with no retry',async t=>{
  for(const failure of ['mismatch','attached','warning','lost']){
    const {state,approve,run}=fixture(t);
    state.afterImport=()=>{
      if(failure==='mismatch')state.obj.policy.description='drift';
      if(failure==='attached')state.extra.virtualServers=['app'];
      if(failure==='warning')state.warnings=['device warning'];
      if(failure==='lost')throw Error('private details');
    };
    const result=await run('update-inactive',await approve());
    assert.equal(outcome(result),'partial');assert(result.backup);assert.equal(state.imports,1);
    assert(!JSON.stringify(result).includes('private details'));
  }
});
