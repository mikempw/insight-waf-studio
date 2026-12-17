import {test} from 'node:test';
import assert from 'node:assert/strict';
import {compile,defaults} from '../public/policy.mjs';
import {allowed} from '../access.mjs';
import {outcome} from '../audit.mjs';
import {connector} from '../connections.mjs';
import {creationProfile,profileFor} from '../compatibility.mjs';
import {createInactive,newRecord,verifyFields} from '../inactive.mjs';

const software={version:'17.5.1.6',build:'0.0.25'};
const policy=compile(defaults()).policy,raw=JSON.stringify({policy}),name=policy.name;
test('built-in 17.5 profile only permits the exact wizard build and never relaxes fleet or replay',()=>{
  assert.match(creationProfile(software),/wizard/);
  assert.throws(()=>profileFor(software));
  assert.throws(()=>creationProfile({...software,build:'0.0.26'}));
  assert.throws(()=>creationProfile({...software,version:'17.5.1.5'}));
  assert.throws(()=>creationProfile(software,new Map([['other',{}]])));
  for(const role of ['admin','operator','analyst','auditor'])for(const op of ['create-preview','create-inactive'])
    assert.equal(allowed(role,'bigip/'+op,{id:'saved'}),role==='admin');
});
test('new policies reject hidden fields, references, arbitrary attachments and unexpected directives',()=>{
  assert.deepEqual(JSON.parse(JSON.stringify(newRecord(raw).doc)),{policy});
  const adjusted=structuredClone(policy);
  adjusted.headers=[{name:'X-Order',type:'explicit',mandatory:true,maskValueInLogs:true}];
  adjusted.urls=[{name:'/orders',protocol:'https',type:'explicit',mandatoryBody:true}];
  adjusted['blocking-settings'].violations.push({name:'VIOL_MANDATORY_HEADER',block:true});
  assert(newRecord(JSON.stringify({policy:adjusted})).doc.policy.headers[0].mandatory);
  adjusted.headers[0].unsafe=true;
  assert.throws(()=>newRecord(JSON.stringify({policy:adjusted})));
  for(const change of [{fullPath:'/Common/'+name},{virtualServers:[]},{active:false},{name:'../bad'},
    {name:'duplicate\n'},{type:'parent'},{description:'unreviewed'},{methods:[{name:'GET',link:'bad'}]},
    {'json-profiles':[{name:'x',defenseAttributes:{$ref:'file'}}]},
    {urls:[{name:'/a',protocol:'https',type:'explicit',urlContentProfiles:[{type:'json'}]}]}])
    assert.throws(()=>newRecord(JSON.stringify({policy:{...policy,...change}})));
  assert.throws(()=>newRecord('{"policy":{},"policy":{}}'));
});
test('fresh export checks every explicit setting, tolerating extra template defaults and reordered named entities',()=>{
  const copy=structuredClone(policy);
  copy.methods.reverse();copy.description='extra';verifyFields(policy,copy);
  copy.methods.push({name:'GET'});assert.throws(()=>verifyFields(policy,copy));
  copy.methods.pop();copy['blocking-settings'].violations[0].block=false;
  assert.throws(()=>verifyFields(policy,copy),/block/);
});
function fixture(){
  const state={...software,active:false,groups:[],devices:[{selfDevice:true}],uploads:0,imports:0,checks:0};
  const saved=[{id:'one',host:'192.0.2.5'},{id:'two',host:'192.0.2.6'}];
  const item={id:'new-id',name,partition:'Common',fullPath:'/Common/'+name,enforcementMode:'transparent'};
  const stats=entries=>({entries:{local:{nestedStats:{entries}}}});
  const c=connector({read:()=>saved,write:()=>assert.fail(),send:async(p,ip,path,token,body,range)=>{
    assert.equal(p.host,ip);assert.equal(token,'device-token');
    if(path.endsWith('/sys/version'))return stats({Version:{description:state.version},Build:{description:state.build}});
    if(path.endsWith('/cm/failover-status'))return stats({status:{description:state.role||'ACTIVE'},color:{description:'green'}});
    if(path.endsWith('/cm/sync-status'))return stats({status:{description:'Standalone'},mode:{description:'standalone'}});
    if(path.endsWith('/cm/device-group'))return {items:state.groups};
    if(path.includes('/cm/device?'))return {items:state.devices};
    if(path.includes('policies?')){
      const items=state.imports||state.collision?[item]:[];
      return {items,totalItems:state.partial?2:items.length};
    }
    if(range){
      state.uploads++;
      if(state.race)state.collision=true;
      if(state.logout)c.logout('owner');
      return {};
    }
    if(path.endsWith('/import-policy/')){
      state.imports++;
      assert.deepEqual(Object.keys(body).sort(),['filename','name']);
      if(state.lost)throw Object.assign(Error('secret upstream details'),{code:'ECONNRESET'});
      return {id:'task',status:'COMPLETED',warnings:state.warnings};
    }
    if(path.endsWith('/policies/new-id')){
      state.checks++;
      return {...item,active:state.active,virtualServers:[],...state.extra,
        ...(state.drift&&state.checks>1?{active:true}:{})};
    }
    if(path.endsWith('/export-policy'))return {id:'export',status:'COMPLETED',file:state.changed?'{"policy":{"name":"other"}}':raw};
    assert.fail(path);
  }});
  const run=(op,b={},owner='owner',pass=null)=>c.action(op,{id:'one',...b},owner,()=>true,
    ctx=>createInactive(ctx,{raw,...b},op==='create-preview',pass));
  return {state,login:(id='one',owner)=>run('connect',{id,token:'device-token'},owner),
    preview:async pass=>({ticket:(await run('create-preview',{},'owner',pass)).ticket,confirm:name}),
    create:(b,owner,pass)=>run('create-inactive',b,owner,pass)};
}
test('connected approval is bound to session, target, current content, exact name and one use',async()=>{
  const f=fixture();await f.login();await f.login('two');await f.login('one','other');
  const ticket=await f.preview();
  await assert.rejects(f.create(ticket,'other'));
  await assert.rejects(f.create({...ticket,id:'two'}));
  await assert.rejects(f.create({...ticket,confirm:'wrong'}));
  await assert.rejects(f.create(ticket));
  await assert.rejects(f.create({...await f.preview(),raw:raw.replace('transparent','blocking')}));
  const prior=await f.preview();await f.login();await assert.rejects(f.create(prior));
  const expired=await f.preview();
  const now=Date.now;
  try{Date.now=()=>now()+301000;await assert.rejects(f.create(expired))}finally{Date.now=now}
  assert.equal(f.state.uploads,0);
  const ok=await f.preview();assert.equal((await f.create(ok)).verified,true);
  await assert.rejects(f.create(ok));assert.equal(f.state.imports,1);
});
test('preview blocks HA, unknown builds, trust peers, partial policy inventory, collisions and missing replay evidence',async()=>{
  for(const issue of [{role:'STANDBY'},{groups:[{type:'sync-failover',autoSync:'disabled'}]},
    {groups:[{type:'sync-only',autoSync:'enabled'}],devices:[{selfDevice:true},{selfDevice:false}]},
    {partial:true},{collision:true},{build:'other'}]){
    const f=fixture();await f.login();Object.assign(f.state,issue);
    await assert.rejects(f.preview());assert.equal(f.state.uploads,0);
  }
  const f=fixture();await f.login();
  const deny=()=>{throw Error('proof expired')};
  await assert.rejects(f.preview(deny),/proof expired/);
  await assert.rejects(f.create(await f.preview(),'owner',deny),/proof expired/);
  assert.equal(f.state.uploads,0);
});
test('interrupted approval, changed target or a competing policy cannot reach import',async()=>{
  for(const issue of [{logout:true},{race:true},{build:'0.0.26'},{collision:true}]){
    const f=fixture();await f.login();const ticket=await f.preview();
    Object.assign(f.state,issue);await assert.rejects(f.create(ticket));
    await assert.rejects(f.create(ticket));assert.equal(f.state.imports,0);
  }
});
test('uncertain writes return a partial audit outcome and never retry or delete',async()=>{
  for(const issue of [{active:true},{drift:true},{warnings:['unsafe']},{lost:true},{changed:true},
    {extra:{virtualServers:undefined}},{extra:{manualVirtualServers:['vip']}},{extra:{virtualServers:['vip']}},
    {extra:{partition:'other'}},{extra:{enforcementMode:'blocking'}}]){
    const f=fixture();await f.login();const ticket=await f.preview();Object.assign(f.state,issue);
    const result=await f.create(ticket);
    assert.equal(result.verified,false);assert.equal(outcome(result),'partial');
    assert(!result.message.includes('secret'));await assert.rejects(f.create(ticket));assert.equal(f.state.imports,1);
  }
});
