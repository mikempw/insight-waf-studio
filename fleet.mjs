import {exportCopy} from './connections.mjs';
import {stagingTarget,compareExport,installed} from './compatibility.mjs';
import {randomUUID,createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import https from 'node:https';
import {setTimeout as sleep} from 'node:timers/promises';
import {check,templates} from './public/policy.mjs';
import {documentOf,object,parse,inspect} from './public/document.mjs';

export const sha=s=>createHash('sha256').update(s).digest('hex');
export const render=doc=>JSON.stringify(doc,null,2)+'\n';

export function inventory(path) {
  if(!path) return ['Chicago','New York','Vegas'].map((site,i)=>({id:'lab-'+(i+1),site,demo:true}));
  const list=JSON.parse(readFileSync(path,'utf8'));
  check(Array.isArray(list) && list.length>0 && list.length<=100,'Invalid inventory');
  for(const t of list) {
    check(typeof t.site==='string' && /^[\w-]{1,40}$/.test(t.id) && typeof t.id==='string' &&
      typeof t.host==='string' && /^[a-z0-9][a-z0-9.-]*$/.test(t.host) &&
      !t.demo && typeof t.ca==='string' && typeof t.tokenFile==='string','Invalid device');
  }
  for(const key of ['id','host']) check(new Set(list.map(t=>t[key])).size===list.length,'Duplicate target');
  return list;
}
export function plan(record,ids,devices) {
  check(Array.isArray(ids) && ids.length>=1 && ids.length<=10 && new Set(ids).size===ids.length,
    'Select 1–10 unique targets.');
  const targets=ids.map(id=>{
    const t=devices.find(x=>x.id===id);
    check(t,'Unknown device');
    return t;
  });
  const groups=targets.map(t=>t.group||t.host||t.id);
  check(new Set(groups).size===groups.length,'Select only one member of each HA group.');
  check(sha(render(record.doc))===record.hash,'Revision integrity check failed.');
  const name=record.doc.policy.name+'_'+record.hash.slice(0,12);
  const doc={policy:{...record.doc.policy,name}};
  const hash=sha(render(doc));
  const approval=sha(JSON.stringify([record.id,hash,targets])).slice(0,16);
  return {name,hash,doc,ids,approval,demo:targets.every(t=>t.demo)};
}

// No redirects, arbitrary destinations, environment proxy or upstream error bodies.
export function transport(t) {
  const ca=readFileSync(t.ca);
  const token=readFileSync(t.tokenFile,'utf8').trim();
  check(token.length>0,'Missing device token');
  return (path,body,upload=false)=>new Promise((resolve,reject)=>{
    const headers={'X-F5-Auth-Token':token,Accept:'application/json'};
    const data=upload?Buffer.from(body):body?Buffer.from(JSON.stringify(body)):null;
    if(data) {
      headers['Content-Type']=upload?'application/octet-stream':'application/json';
      headers['Content-Length']=data.length;
      if(upload) headers['Content-Range']=upload;
    }
    const req=https.request({hostname:t.host,port:443,ca,rejectUnauthorized:true,minVersion:'TLSv1.2',
      path,headers,method:data?'POST':'GET',agent:false,signal:AbortSignal.timeout(12000)},res=>{
      const chunks=[];
      let size=0;
      res.on('error',reject);
      res.on('data',c=>{
        if((size+=c.length)>(path.startsWith('/mgmt/tm/asm/tasks/export-policy')?12:2)*1024*1024) res.destroy(new Error('Large response'));
        else chunks.push(c);
      });
      res.on('end',()=>{
        if(res.statusCode<200||res.statusCode>=300) return reject(new Error('Device HTTP '+res.statusCode));
        try {resolve(JSON.parse(Buffer.concat(chunks).toString()||'{}'))} catch(e){reject(e)}
      });
    });
    req.on('error',reject);
    req.end(data);
  });
}
const base='/mgmt/tm/asm/';
export async function stage(p,call,pause=sleep,approved=null,valid=()=>true) {
  const verify=async()=>{
    const now=await stagingTarget(call,p.doc);
    check(!approved||JSON.stringify(now)===JSON.stringify(approved),'TMOS profile changed. Review again.');
    check(valid(),'Session or storage changed.');
    return now;
  };
  const fullPath='/Common/'+p.name;
  const lookup=async()=>{
    const r=await call(base+'policies?$select=id,name,fullPath,partition,enforcementMode,active,virtualServers,manualVirtualServers');
    check(Array.isArray(r.items) && !r.nextLink && (r.totalItems==null || Number(r.totalItems)===r.items.length),
      'Incomplete inventory');
    return r.items.filter(x=>x.fullPath===fullPath || x.name===p.name);
  };
  check(!(await lookup()).length,'Policy already exists');
  approved=await verify();
  const filename=await uploadPolicy(p,call,valid);
  await verify();
  check(!(await lookup()).length&&valid(),'Target changed before import.');
  await importPolicy(call,{filename,policy:{fullPath}},pause);
  const rows=await lookup();
  check(rows.length===1 && (rows[0].fullPath??('/'+rows[0].partition+'/'+rows[0].name))===fullPath &&
    rows[0].enforcementMode===p.doc.policy.enforcementMode&&rows[0].active===false&&
    ['virtualServers','manualVirtualServers'].every(k=>rows[0][k]===undefined||Array.isArray(rows[0][k])&&!rows[0][k].length),'Readback failed');
  const {raw}=await exportCopy(call,rows[0].id,'json');
  compareExport(raw,p.doc,fullPath);
  await verify();
}

export async function uploadPolicy(p,call,valid=()=>true){
  const filename='studio-'+randomUUID()+'.json';
  const data=render(p.doc);
  check(sha(data)===p.hash,'Plan changed');
  const bytes=Buffer.from(data);
  check(bytes.length<=4*1024*1024,'Rendered policy exceeds 4 MiB.');
  const chunk=512*1024;
  for(let start=0;start<bytes.length;start+=chunk){
    check(valid(),'Staging session expired.');
    const part=bytes.subarray(start,start+chunk);
    const ack=await call(base+'file-transfer/uploads/'+filename,part,start+'-'+(start+part.length-1)+'/'+bytes.length);
    check(ack&&!ack.error,'Upload rejected.');
  }
  return filename;
}
export async function importPolicy(call,body,pause=sleep){
  const task=base+'tasks/import-policy/';
  let r=await call(task,body);
  const id=r.id;
  check(typeof id==='string' && id.length<=160 && /^[\w-]+$/.test(id),'Invalid import task');
  for(let i=0;i<60;i++) {
    check(!r.error && !r.result?.error && ![r.warnings,r.result?.warnings].some(w=>Array.isArray(w)?w.length:!!w),
      'Import needs review');
    if(r.status==='COMPLETED')return r;
    check(['NEW','STARTED','RUNNING','PENDING','IN_PROGRESS','CREATED','QUEUED'].includes(r.status),'Unexpected task status');
    await pause(1000);
    r=await call(task+id);
    check(r.id===id,'Task changed');
  }
  throw new Error('Import timed out');
}

// Distribution is narrower than local editing. Only self-contained documents
// with a safe new name are eligible. Never resolve references on the server.
export function workspaceRecord(raw){
  check(typeof raw==='string'&&Buffer.byteLength(raw)<=4*1024*1024,'Use a self-contained policy up to 4 MiB for staging.');
  const {root,policy:p}=documentOf(raw);
  check(p===root||Object.keys(root).length===1,'Review wrapper metadata before staging.');
  check(/^[a-zA-Z][a-zA-Z0-9_-]{0,47}$/.test(p.name)&&['blocking','transparent'].includes(p.enforcementMode),
    'Use a simple policy name up to 48 characters and an explicit enforcement mode.');
  check(!Object.hasOwn(p,'fullPath')||p.fullPath==='/Common/'+p.name,'Review fullPath before staging.');
  check(!p.type||p.type==='security','Parent policies require manual review.');
  check(Object.hasOwn(templates,p.template?.name),'Review the base template before staging.');
  function local(x,depth=0){
    check(depth<100,'Excessive nesting for staging.');
    if(typeof x==='string'){
      check(!/(?:https?|ftp|file|smb):\/\/|^\/\/|^\\\\/i.test(x),'External locations need manual review.');
    }
    if(!object(x)&&!Array.isArray(x))return;
    for(const [k,v] of Object.entries(x)){
      check(!['$ref','$action','link','importUrl','fileReference','__proto__','prototype','constructor'].includes(k),
        'Remove external references and mutation directives before staging.');
      if(k==='isBase64')check(v===false,'Encoded content requires manual review.');
      if(k==='contents'){
        check(typeof v==='string','Invalid inline file.');
        const embedded=parse(v);
        check(object(embedded),'Only inline JSON schemas are supported in staging.');
        local(embedded,depth+1);
      }else local(v,depth+1);
    }
  }
  local(p);
  const findings=inspect(p);
  check(findings.length<=200&&!findings.some(r=>r.level==='Check'||!installed.size&&r.text.startsWith('Outside the 17.1')),
    'Resolve policy errors and unrecognized fields in the workspace before staging.');
  const doc={policy:{...p}};
  delete doc.policy.fullPath;
  const data=render(doc);
  check(Buffer.byteLength(data)<=4*1024*1024,'Rendered document exceeds 4 MiB.');
  const hash=sha(data);
  return {id:'work-'+sha(raw),doc,hash,findings};
}
