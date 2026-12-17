import {check} from './public/policy.mjs';
import {createHash} from 'node:crypto';

const idPattern=/^CVE-\d{4}-\d{4,19}$/;
const digest=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');
const day=86400000;
function key(row){return JSON.stringify([row.application,row.deployment,row.component,row.cve])}
function label(value){
  check(typeof value==='string'&&/^[a-zA-Z0-9@][a-zA-Z0-9_@./:+~-]{0,126}$/.test(value),'Use short identifiers without spaces or credentials.');
  return value;
}
export function scan(db,report,now=Date.now()){
  const {application,deployment,scanId,scannedAt,findings}=report;
  [application,deployment,scanId].forEach(label);
  const time=Date.parse(scannedAt);
  check(typeof scannedAt==='string'&&/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{3})?Z$/.test(scannedAt)&&time<=now&&
    new Date(time).toISOString()===(scannedAt.length===20?scannedAt.slice(0,-1)+'.000Z':scannedAt),'Use an actual scan time in UTC, no later than now.');
  check(Array.isArray(findings)&&findings.length&&findings.length<=1000,'Import 1–1,000 explicit findings.');
  const rows=new Map((db.findings||[]).map(r=>[key(r),r])),seen=new Set();
  const evidence=digest(report);
  for(const f of findings){
    check(f&&typeof f.cve==='string'&&idPattern.test(f.cve)&&['affected','fixed'].includes(f.status),'Use a CVE identifier and affected or fixed status.');
    const row={application,deployment,component:label(f.component),version:label(f.version),cve:f.cve,scanId,time,evidence};
    const id=key(row),prior=rows.get(id);
    check(!seen.has(id),'Duplicate component and CVE in this scan.');seen.add(id);
    if(prior?.evidence===evidence)continue;
    check(!prior||prior.time<time&&prior.scanId!==scanId&&prior.firstScan!==scanId,'Use a new scan ID and a later observation for this deployment.');
    check(f.status!=='fixed'||prior,'A fix requires an earlier affected finding for this deployment and component.');
    row.firstScan=prior?.firstScan??scanId;
    row.status=f.status==='fixed'?'fixed':prior?.status==='fixed'||prior?.status==='reopened'?'reopened':'open';
    row.lastAffected=f.status==='affected'?{scanId,time,version:row.version,evidence}:prior.lastAffected;
    rows.set(id,row);
  }
  check(rows.size<=2000,'The Studio review limit is 2,000 findings.');
  db.findings=[...rows.values()];
  return {evidence,count:seen.size};
}
export function metadata(entry,source,now=Date.now()){
  const c=entry?.cve;
  check(c&&typeof c.id==='string'&&idPattern.test(c.id)&&typeof c.lastModified==='string'&&c.lastModified.length<=35,'Malformed NVD record.');
  const modified=Date.parse(c.lastModified.replace(/Z?$/,'Z'));
  check(Number.isFinite(modified),'Missing NVD revision.');
  const result={id:c.id,modified,source,updated:now,kev:typeof c.cisaExploitAdd==='string'&&/^\d{4}-\d\d-\d\d$/.test(c.cisaExploitAdd),
    state:typeof c.vulnStatus==='string'?c.vulnStatus.slice(0,40):'Unknown'};
  for(const metric of ['cvssMetricV40','cvssMetricV31','cvssMetricV30','cvssMetricV2']){
    const values=c.metrics?.[metric];
    if(!Array.isArray(values))continue;
    const data=(values.find(m=>m?.type==='Primary')||values[0])?.cvssData;
    if(Number.isFinite(data?.baseScore)&&data.baseScore>=0&&data.baseScore<=10){
      result.score=data.baseScore;result.cvss=String(data.version||'').slice(0,4);break;
    }
  }
  return result;
}
export function feed(db,input,source='file',now=Date.now()){
  check(input.version==='2.0'&&Array.isArray(input.vulnerabilities)&&input.vulnerabilities.length<=10000,'Use an NVD 2.0 JSON response or feed subset.');
  const watched=new Set(db.findings?.map(r=>r.cve));
  const all={...db.nvd};let count=0;
  for(const item of input.vulnerabilities){
    const record=metadata(item,source,now);
    if(!watched.has(record.id))continue;
    const old=all[record.id];
    if(old?.source==='NVD'&&source==='file'||source===old?.source&&old.modified>record.modified)continue;
    all[record.id]=record;count++;
  }
  check(count,'No matching updates. Import a scan first or check the feed revision.');
  db.nvd=all;
  return {count,evidence:digest(input)};
}
export function dashboard(db,online,now=Date.now()){
  const rows=(db.findings||[]).map(row=>{
    const nvd=db.nvd?.[row.cve];
    return {...row,nvd,stale:!nvd||now-nvd.updated>2*day,review:row.status==='fixed'&&
      (!nvd||nvd.modified>row.time||now-row.time>30*day||now-nvd.updated>2*day)};
  });
  const rank=r=>r.status==='fixed'?r.review?1:0:r.nvd?.kev?4:r.status==='reopened'?3:2;
  rows.sort((a,b)=>rank(b)-rank(a)||(b.nvd?.score||0)-(a.nvd?.score||0)||b.time-a.time);
  return {rows,online};
}
export async function lookup(id,request=fetch){
  check(typeof id==='string'&&idPattern.test(id),'Invalid CVE identifier.');
  const response=await request('https://services.nvd.nist.gov/rest/json/cves/2.0?cveId='+id,
    {redirect:'error',signal:AbortSignal.timeout(15000),headers:{Accept:'application/json'}});
  check(response.ok,'NVD unavailable.');
  let size=0;const parts=[];
  for await(const chunk of response.body){
    check((size+=chunk.length)<=4194304,'NVD response too large.');parts.push(chunk);
  }
  const data=JSON.parse(Buffer.concat(parts));
  check(data.version==='2.0'&&data.vulnerabilities?.length===1&&data.vulnerabilities[0]?.cve?.id===id,'Unexpected NVD response.');
  return data;
}
// Refresh only identifiers in authenticated reports. Never transmit an asset,
// component, version, policy, scanner payload or credential.
export function refreshNvd(read,write){
  const retry=new Map();
  async function tick(){
    const db=read(),now=Date.now();
    const id=db.findings?.map(row=>row.cve).find(id=>{
      const rec=db.nvd?.[id];
      return (!rec||rec.source!=='NVD'||now-rec.updated>=day)&&(retry.get(id)||0)<=now;
    });
    if(!id)return;
    try{
      const data=await lookup(id);
      write(data);retry.delete(id);
    }catch{
      retry.set(id,Date.now()+3600000);
      console.error('NVD refresh failed. Cached records retained. Retrying in one hour.');
    }
  }
  async function next(){
    try{await tick()}finally{setTimeout(next,7000).unref()}
  }
  setTimeout(next,7000).unref();
}
