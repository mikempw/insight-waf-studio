// Start with a fresh simulated data directory. Tests never enable a device target.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {defaults} from '../public/policy.mjs';
const url='http://127.0.0.1:8080';
const token=readFileSync(process.argv[2],'utf8').trim();
async function api(route,body={},status=200,auth=token,origin=url){
  const r=await fetch(url+'/api/'+route,{method:'POST',headers:{Origin:origin,Authorization:'Bearer '+auth,
    'Content-Type':'application/json'},body:JSON.stringify(body)});
  const result=await r.json();
  assert.equal(r.status,status,route+' '+JSON.stringify(result.error));
  return result;
}
assert.equal((await fetch(url+'/healthz')).status,200);
for(const path of ['/','/studio.css','/app.mjs','/reports.mjs','/devices.mjs','/policy.mjs','/import.mjs','/workspace.mjs','/wizard.mjs','/entities.mjs','/comparison.mjs','/live.mjs','/provision.mjs','/catalog.mjs','/traffic.mjs','/document.mjs','/checkpoint.mjs','/playback.mjs']){
  assert.equal((await fetch(url+path)).status,200);
}
await api('state',{},401,'bad-token');
await api('state',{},403,token,'https://third-party.invalid');
assert.equal((await api('state')).demo,true);
const draft=defaults();
const v=await api('save',{draft});
assert.equal(v.n,1);
await api('save',{draft},400);
draft.mode='blocking';
const v2=await api('save',{draft});
assert.equal(v2.n,2);
const which={id:v2.id,ids:['lab-1','lab-2']};
const p=await api('plan',which);
await api('stage',{...which,ids:['lab-3'],ticket:p.ticket,confirm:p.name},400);
const q=await api('plan',which);
const request={...which,ticket:q.ticket,confirm:q.name};
assert.equal((await api('stage',request)).results.length,2);
await api('stage',request,400);
assert.equal((await api('state')).devices[1].current,q.name);
const signIn=async()=> (await api('session')).session;
const session1=await signIn(),session2=await signIn();
async function asUser(key,route,data,status=200){
  const r=await fetch(url+'/api/'+route,{method:'POST',headers:{Origin:url,'X-Studio-Session':key,'Content-Type':'application/json'},body:JSON.stringify(data)});
  const out=await r.json();
  assert.equal(r.status,status,route+' '+(out.error||''));
  return out;
}
const raw=JSON.stringify(v.doc);
const target={raw,ids:['lab-1']};
const review=await asUser(session1,'work-plan',target);
assert.equal(JSON.parse(review.preview).policy.name,review.name);
const approved={...target,ticket:review.ticket,confirm:review.name};
await asUser(session2,'work-stage',approved,400);
const other=await asUser(session1,'work-plan',target);
await asUser(session1,'work-stage',{...approved,ticket:other.ticket,raw:JSON.stringify(v2.doc)},400);
const final=await asUser(session1,'work-plan',target);
await asUser(session1,'work-stage',{...approved,ticket:final.ticket});
await asUser(session1,'work-stage',{...approved,ticket:final.ticket},400);
await asUser(session1,'sandbox/status',{},400);
assert.equal((await api('state')).versions.length,2);
console.log('Full policy preflight, approval isolation, drift and single-use simulation passed');
console.log('Health, static assets, auth, origin, versioning, approval binding and two-target simulation passed');
for(const scenario of ['baseline','block-upload','weaken','wrong-pool']){
  const start=performance.now();
  const r=await api('replay',{scenario});
  assert(r.cleanup && r.purged && r.records===3);
  assert.equal(r.verdict,scenario==='baseline'?'PASS':'FAIL');
  console.log(scenario,r.verdict,'as expected, including cleanup and purge in',Math.round(performance.now()-start),'ms');
}
