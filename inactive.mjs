// Direct creation is a separate operation from fleet staging. Only a new name,
// never a policy reference, is sent to the ASM import task.
import {randomUUID} from 'node:crypto';
import {check,validateBasics} from './public/policy.mjs';
import {validateNewRules,validateURLFlags} from './public/entities.mjs';
import {object,parse} from './public/document.mjs';
import {describe,validateFor} from './compatibility.mjs';
import {workspaceRecord,uploadPolicy,importPolicy,render} from './fleet.mjs';
import {exportCopy} from './connections.mjs';

function only(row,keys){
  check(object(row)&&Object.keys(row).every(k=>keys.includes(k)),
    'Direct creation supports wizard settings and JSON endpoints. Download advanced drafts for separate review.');
}

// Keep the built-in 17.5.1.6 profile narrow. Nothing is silently stripped from
// the submitted policy. The quick builder validates the core fields.
export function newRecord(raw){
  const record=workspaceRecord(raw);
  const p=record.doc.policy;
  const input=parse(raw);
  check(input.policy&&!Object.hasOwn(input.policy,'fullPath'),'Start with a new policy without a full path.');
  const groups=['headers','parameters','filetypes','cookies'];
  only(p,['name','template','enforcementMode','methods','blocking-settings','json-profiles','urls',...groups]);
  only(p.template,['name']);
  check(Array.isArray(p.methods),'Select methods in Basics.');
  for(const method of p.methods)only(method,['name']);
  validateBasics({name:p.name,template:p.template.name,mode:p.enforcementMode,methods:p.methods.map(m=>m.name)});
  only(p['blocking-settings'],['violations']);
  validateNewRules('violations',p['blocking-settings'].violations);
  for(const group of groups)if(Object.hasOwn(p,group))validateNewRules(group,p[group]);
  const {'json-profiles':profiles=[],urls=[]}=p;
  check(Array.isArray(profiles)&&profiles.length<=100&&Array.isArray(urls)&&urls.length<=100,
    'Use up to 100 HTTPS paths and 100 JSON profiles.');
  const names=new Set(),paths=new Set();
  for(const profile of profiles){
    only(profile,['name','handleJsonValuesAsParameters','defenseAttributes']);
    check(typeof profile.name==='string'&&/^[\w.-]{1,128}$/.test(profile.name)&&!names.has(profile.name),
      'Use unique, simple JSON profile names.');
    names.add(profile.name);
    check(profile.handleJsonValuesAsParameters===undefined||typeof profile.handleJsonValuesAsParameters==='boolean',
      'Check JSON parameter handling.');
    const limits=profile.defenseAttributes??{};
    only(limits,['maximumTotalLengthOfJSONData','maximumValueLength','maximumStructureDepth',
      'maximumArrayLength','tolerateJSONParsingWarnings']);
    for(const [key,v] of Object.entries(limits))check(key==='tolerateJSONParsingWarnings'?typeof v==='boolean':
      v==='any'||Number.isInteger(v)&&v>=0&&v<=2147483647,'Check JSON profile limits.');
  }
  for(const u of urls){
    check(object(u),'Expected an HTTPS path.');
    const {name,type,protocol,urlContentProfiles,...flags}=u;
    validateURLFlags(flags);
    check(typeof u.name==='string'&&/^\/[A-Za-z0-9_./~*-]{0,511}$/.test(u.name)&&!u.name.includes('//')&&
      !u.name.split('/').some(x=>x==='.'||x==='..')&&!paths.has(u.name)&&u.protocol==='https'&&
      u.type===(u.name.includes('*')?'wildcard':'explicit'),'Use unique HTTPS paths with a matching path type.');
    paths.add(u.name);
    if(u.urlContentProfiles===undefined)continue;
    check(Array.isArray(u.urlContentProfiles)&&u.urlContentProfiles.length===1,'Use one JSON rule per endpoint.');
    const rule=u.urlContentProfiles[0];
    only(rule,['headerName','headerValue','headerOrder','type','contentProfile']);
    only(rule.contentProfile,['name']);
    check(rule.headerName==='Content-Type'&&rule.headerValue==='*json*'&&rule.headerOrder===1&&
      rule.type==='json'&&names.has(rule.contentProfile.name),'Use a wizard JSON endpoint with a local profile.');
  }
  return record;
}

async function profile(call,doc){
  const info=await describe(call);
  check(info.creation,'This build needs a reviewed schema. Built-in creation covers 17.5.1.6 build 0.0.25 and 17.1.');
  check(info.singleCandidate,'Creation requires an active standalone device without failover groups. Check ConfigSync.');
  if(!info.standalone){
    // A standalone VE can have automatic sync-only groups. Prove there is
    // exactly one member in its trust domain before allowing this operation.
    const devices=await call('/mgmt/tm/cm/device?$select=name,selfDevice');
    check(Array.isArray(devices?.items)&&devices.items.length===1&&!devices.nextLink&&
      Number(devices.totalItems??1)===1&&[true,'true'].includes(devices.items[0]?.selfDevice),
      'Could not verify a single standalone device. Review the trust domain and device groups.');
  }
  if(info.schema)validateFor(doc,info);
  return {version:info.version,build:info.build,schema:info.creation,automatic:info.automatic,standalone:info.standalone};
}

// Full BIG-IP exports may expand inherited settings and reorder named rows.
// Require every explicit field and unambiguous row, including false flags.
export function verifyFields(expected,actual,key='policy'){
  const message='Re-export differs at '+key+'. Review the new policy on BIG-IP.';
  if(Array.isArray(expected)){
    check(Array.isArray(actual),message);
    for(const item of expected){
      const matches=actual.filter(row=>object(row)&&(item.name!==undefined?
        row.name===item.name&&(!item.protocol||row.protocol===item.protocol):
        row.headerOrder===item.headerOrder));
      check(matches.length===1,message);
      verifyFields(item,matches[0],key);
    }
  }else if(object(expected)){
    check(object(actual)&&!Object.hasOwn(actual,'$action')&&!Object.hasOwn(actual,'$ref'),message);
    for(const [k,v] of Object.entries(expected))verifyFields(v,actual[k],key+'.'+k);
  }else check(actual===expected,message);
}

export async function createInactive({session,saved,call,refresh},body,preview,requirePass){
  const prior=session.creation;
  delete session.creation;
  const record=newRecord(body.raw);
  const {doc,hash}=record,p=doc.policy,name=p.name,fullPath='/Common/'+name;
  const results=[{device:saved.id}];
  const ensureFresh=()=>check(prior&&prior.ticket===body.ticket&&prior.hash===hash&&
    prior.until>Date.now()&&body.confirm===name,'Review this exact draft and confirm its name again.');
  if(!preview)ensureFresh();
  const preflight=async()=>{
    const target=await profile(call,doc);
    if(!preview)check(JSON.stringify(target)===JSON.stringify(prior.target),'Device profile changed. Review again.');
    const rows=await refresh();
    check(!rows.some(x=>x.name.toLowerCase()===name.toLowerCase()),
      'A policy with this name already exists. Choose another name. Studio will not replace it.');
    if(requirePass)await requirePass(hash,[target]);
    return target;
  };
  const target=await preflight();
  if(preview){
    const ticket=randomUUID(),until=Date.now()+300000;
    session.creation={ticket,until,hash,target};
    return {ticket,until,hash,target,results,name,fullPath,host:saved.host,preview:render(doc)};
  }
  ensureFresh();
  const filename=await uploadPolicy(record,call);
  await preflight();
  ensureFresh();
  let phase='import';
  try{
    const task=await importPolicy(call,{filename,name});
    phase='verification';
    const rows=await refresh();
    const matches=rows.filter(x=>x.name===name&&x.partition==='Common');
    check(matches.length===1,'Cannot identify one new policy in Common.');
    const id=matches[0].id;
    const link=task.result?.policyReference?.link;
    check(link===undefined||link.split('?')[0]==='https://localhost/mgmt/tm/asm/policies/'+id,
      'Import result does not match the new policy.');
    const read=async()=>{
      const row=await call('/mgmt/tm/asm/policies/'+id);
      check(row.id===id&&row.name===name&&(row.fullPath??'/'+row.partition+'/'+row.name)===fullPath&&
        (row.partition??'Common')==='Common'&&row.enforcementMode===p.enforcementMode&&row.active===false&&
        Array.isArray(row.virtualServers)&&row.virtualServers.length===0&&
        (row.manualVirtualServers===undefined||Array.isArray(row.manualVirtualServers)&&!row.manualVirtualServers.length),
        'Could not verify the path, mode, inactive state and empty virtual server list.');
    };
    await read();
    const exported=parse((await exportCopy(call,id,'json')).raw);
    check(exported?.policy&&Object.keys(exported).length===1&&
      (exported.policy.fullPath??fullPath)===fullPath,'Unexpected policy export identity.');
    verifyFields(p,exported.policy);
    await read();
    check(JSON.stringify(await profile(call,doc))===JSON.stringify(target),'Device profile changed during import.');
    return {hash,results,fullPath,rows,id:saved.id,policy:id,verified:true};
  }catch(e){
    // A response can be lost after BIG-IP has created the object. Never retry,
    // delete, or assume success based only on task acceptance.
    if(e.expired)session.until=0;
    const detail=e.code||e instanceof TypeError||e instanceof SyntaxError?'Check the device and management connection.':e.message;
    return {hash,fullPath,verified:false,results:[{device:saved.id,status:'Check device'}],
      message:'Unconfirmed '+phase+'. '+detail+' Refresh policies and inspect BIG-IP before retrying.'};
  }
}
