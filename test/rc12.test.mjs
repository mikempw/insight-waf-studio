import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {profiles,profileFor,validateFor,describe,stagingTarget,compareExport} from '../compatibility.mjs';
import {allowed} from '../access.mjs';
import {sha} from '../fleet.mjs';

test('trusted schema profile requires the exact build, checksum and valid data',t=>{
  const dir=mkdtempSync(tmpdir()+'/profile-');t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const path=dir+'/schema.json',manifest=dir+'/manifest.json';
  const schema=JSON.stringify({type:'object',properties:{policy:{type:'object',properties:{name:{type:'string'}},required:['name']}}});
  const profile={version:'17.5.1',build:'2.3',sha256:sha(schema),path};
  writeFileSync(path,schema);writeFileSync(manifest,JSON.stringify([profile]));
  const map=profiles(manifest);
  assert.equal(validateFor({policy:{name:'orders'}},profile,map).schema,profile.sha256);
  assert.throws(()=>validateFor({policy:{}},profile,map));
  for(const override of [{build:'2.4'},{version:'17.1.0'},{version:'21.1.1'}])
    assert.throws(()=>profileFor({...profile,...override},map));
  assert.throws(()=>profileFor(profile,new Map()));
  writeFileSync(path,schema+' ');assert.throws(()=>profiles(manifest));
});
test('device compatibility report identifies a standby without disclosing names or relaxing staging',async()=>{
  const entries=data=>({entries:{'https://localhost/mgmt/tm/sys/version/0':{nestedStats:{entries:data}}}});
  const values=[entries({Version:{description:'21.1.0'},Build:{description:'1.2'}}),
    entries({status:{description:'STANDBY'},color:{description:'green'}}),
    entries({status:{description:'In Sync'}}),{items:[{name:'secret',autoSync:'enabled',type:'sync-failover'}]}];
  const read=()=>{const results=[...values];return async(...args)=>{assert.equal(args.length,1);return results.shift()}};
  const info=await describe(read());
  assert.equal(info.schema,null);assert.equal(info.standalone,false);assert(info.automatic);assert.equal(info.clustered,1);
  assert(!JSON.stringify(info).includes('secret'));assert.equal(info.version,'21.1.0');
  await assert.rejects(stagingTarget(read(),{}));assert(!allowed('auditor','bigip/compatibility'));
  values[3].nextLink='https://example.invalid';await assert.rejects(describe(read()));
});
test('round trip tolerates key order and the generated fullPath only',()=>{
  const expected={policy:{name:'test',nested:{a:1,b:true},rules:[1,2]}};
  const match=policy=>compareExport(JSON.stringify({policy}),expected,'/Common/test');
  match({rules:[1,2],name:'test',nested:{b:true,a:1},fullPath:'/Common/test'});
  for(const diff of [{rules:[2,1]},{nested:{a:1,b:false}},{extra:1},{fullPath:'/Other/test'}])
    assert.throws(()=>match({...expected.policy,...diff}));
  assert.throws(()=>compareExport('{"policy":{"name":"test","name":"test"}}',expected,'/Common/test'));
});
