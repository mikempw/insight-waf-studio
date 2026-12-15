import {randomUUID,createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import https from 'node:https';
import {setTimeout as sleep} from 'node:timers/promises';
import {check} from './public/policy.mjs';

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
      if(upload) headers['Content-Range']='0-'+(data.length-1)+'/'+data.length;
    }
    const req=https.request({hostname:t.host,port:443,ca,rejectUnauthorized:true,minVersion:'TLSv1.2',
      path,headers,method:data?'POST':'GET',agent:false,signal:AbortSignal.timeout(12000)},res=>{
      const chunks=[];
      let size=0;
      res.on('error',reject);
      res.on('data',c=>{
        if((size+=c.length)>2**21) res.destroy(new Error('Large response'));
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
export async function stage(p,call,pause=sleep) {
  const fullPath='/Common/'+p.name;
  const lookup=async()=>{
    const r=await call(base+'policies?$select=id,name,fullPath,partition,enforcementMode');
    check(Array.isArray(r.items) && !r.nextLink && (r.totalItems==null || Number(r.totalItems)===r.items.length),
      'Incomplete inventory');
    return r.items.filter(x=>x.fullPath===fullPath || x.name===p.name);
  };
  check(!(await lookup()).length,'Policy already exists');
  const filename='studio-'+randomUUID()+'.json';
  const data=render(p.doc);
  check(sha(data)===p.hash,'Plan changed');
  await call(base+'file-transfer/uploads/'+filename,data,true);
  const task=base+'tasks/import-policy/';
  let r=await call(task,{filename,policy:{fullPath}});
  const id=r.id;
  check(typeof id==='string' && /^[\w-]+$/.test(id),'Invalid import task');
  for(let i=0;i<60;i++) {
    check(!r.error && !r.result?.error && ![r.warnings,r.result?.warnings].some(w=>Array.isArray(w)?w.length:!!w),
      'Import needs review');
    if(r.status==='COMPLETED') {
      const rows=await lookup();
      check(rows.length===1 && (rows[0].fullPath??('/'+rows[0].partition+'/'+rows[0].name))===fullPath &&
        rows[0].enforcementMode===p.doc.policy.enforcementMode,'Readback failed');
      return;
    }
    check(['NEW','STARTED','RUNNING','PENDING','IN_PROGRESS','CREATED','QUEUED'].includes(r.status),'Unexpected task status');
    await pause(1000);
    r=await call(task+id);
    check(r.id===id,'Task changed');
  }
  throw new Error('Import timed out');
}
