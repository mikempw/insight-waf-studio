import {readFileSync} from 'node:fs';
import {createRequire} from 'node:module';
import {createHash} from 'node:crypto';
import {check} from './public/policy.mjs';
import {parse} from './public/document.mjs';

function software({version,build}={}){
  check(typeof version==='string'&&/^\d{1,2}(?:\.\d{1,4}){1,4}$/.test(version)&&
    typeof build==='string'&&/^[0-9][a-zA-Z0-9.-]{0,48}$/.test(build),'Check the TMOS version and build.');
  return version+'+'+build;
}
// A trusted operator mounts the manifest and each reviewed schema locally.
// Never compile user or appliance input as a schema or fetch a URL.
export function profiles(file){
  const map=new Map();
  if(!file)return map;
  const rows=JSON.parse(readFileSync(file,'utf8'));
  check(Array.isArray(rows)&&rows.length>0&&rows.length<=32,'Check the schema manifest.');
  const require=createRequire(import.meta.url),Ajv=require('ajv'),formats=require('ajv-formats');
  for(const r of rows){
    const key=software(r);
    check(!map.has(key)&&typeof r.path==='string'&&r.path.startsWith('/'),'Check the schema file path or duplicate build.');
    const raw=readFileSync(r.path);
    check(raw.length<=4194304&&createHash('sha256').update(raw).digest('hex')===r.sha256,'Schema size or SHA-256 mismatch.');
    const schema=JSON.parse(raw);
    check(schema?.properties?.policy&&schema.$async===undefined,'Provide a synchronous declarative schema with a policy root.');
    const ajv=new Ajv({strictSchema:true,strictTypes:false,strictTuples:false,strictRequired:false,ownProperties:true,addUsedSchema:false});
    formats(ajv);
    map.set(key,{validate:ajv.compile(schema),sha256:r.sha256});
  }
  return map;
}
export const installed=profiles(process.env.POLICY_SCHEMA_FILE);
export function profileFor(info,map=installed){
  const key=software(info),entry=map.get(key);
  if(entry)return {version:info.version,build:info.build,schema:entry.sha256};
  check(!map.size&&info.version.split('.').slice(0,2).join('.')==='17.1',
    'No reviewed policy schema for TMOS '+key+'. Mount the matching schema and restart Studio.');
  return {version:info.version,build:info.build,schema:'17.1 field index'};
}
export function validateFor(doc,info,map=installed){
  const result=profileFor(info,map),entry=map.get(software(info));
  if(entry){
    const valid=entry.validate(JSON.parse(JSON.stringify(doc)));
    check(valid===true,'Policy fails the mounted schema for TMOS '+software(info)+'. Review policy fields and types.');
  }
  return result;
}
function field(data,key){
  const values=[];
  function walk(v){
    if(!v||typeof v!=='object')return;
    for(const [k,item] of Object.entries(v)){
      if(k.toLowerCase()===key&&typeof item?.description==='string')values.push(item.description);
      else if(k==='entries'||k==='nestedStats'||k.startsWith('https://')||k==='local')walk(item);
    }
  }
  walk(data);check(values.length===1,'Missing or ambiguous BIG-IP status.');return values[0];
}
const permitted=(a,s)=>a.includes(s)?s:'Unknown';
// A creation-only profile never grants schema coverage to staging or replay.
export function creationProfile(info,map=installed){
  if(!map.size&&software(info)==='17.5.1.6+0.0.25')return 'Studio wizard · 17.5.1.6';
  return profileFor(info,map).schema;
}
export async function describe(call){
  const version=await call('/mgmt/tm/sys/version');
  const info={version:field(version,'version'),build:field(version,'build')};
  software(info);
  const fail=await call('/mgmt/tm/cm/failover-status'),sync=await call('/mgmt/tm/cm/sync-status');
  const groups=await call('/mgmt/tm/cm/device-group');
  check(Array.isArray(groups.items)&&!groups.nextLink&&Number(groups.totalItems??groups.items.length)===groups.items.length,'Incomplete device groups.');
  const role=permitted(['ACTIVE','STANDBY','OFFLINE'],field(fail,'status'));
  const state=permitted(['Standalone','In Sync','Changes Pending','Disconnected','Awaiting Initial Sync','Sync Failure'],field(sync,'status'));
  const automatic=groups.items.some(g=>!['disabled','none'].includes(g.autoSync));
  const clustered=groups.items.filter(g=>g.type==='sync-failover').length;
  const standalone=role==='ACTIVE'&&field(fail,'color')==='green'&&state==='Standalone'&&field(sync,'mode')==='standalone'&&
    !automatic&&groups.items.every(g=>g.type==='sync-only');
  let schema=null;
  try{schema=profileFor(info).schema}catch{}
  let creation=null;
  try{creation=creationProfile(info)}catch{}
  const singleCandidate=role==='ACTIVE'&&field(fail,'color')==='green'&&state==='Standalone'&&
    groups.items.every(g=>g.type==='sync-only'&&['enabled','disabled','none'].includes(g.autoSync));
  return {...info,role,state,automatic,clustered,standalone,schema,creation,singleCandidate};
}
export async function stagingTarget(call,doc){
  const target=await describe(call);
  check(target.standalone,'Direct staging needs an active standalone target. Check device role, groups and ConfigSync.');
  return validateFor(doc,target);
}
export function compareExport(raw,expected,fullPath){
  const exported=parse(raw);
  check(exported?.policy?.name===expected.policy.name&&Object.keys(exported).length===1,'Unexpected staged export identity.');
  if(Object.hasOwn(exported.policy,'fullPath')){
    check(exported.policy.fullPath===fullPath,'Staged policy path changed.');
    delete exported.policy.fullPath;
  }
  function canonical(value){
    if(value===null||typeof value!=='object'||JSON.isRawJSON(value))return JSON.stringify(value);
    if(Array.isArray(value))return '['+value.map(canonical).join(',')+']';
    return '{'+Object.keys(value).sort().map(k=>JSON.stringify(k)+':'+canonical(value[k])).join(',')+'}';
  }
  check(canonical(exported)===canonical(expected),'Staged policy content differs. Review the device export.');
}
