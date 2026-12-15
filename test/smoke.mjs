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
for(const path of ['/','/studio.css','/app.mjs','/devices.mjs','/policy.mjs','/import.mjs']){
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
console.log('Health, static assets, auth, origin, versioning, approval binding and two-target simulation passed');
for(const scenario of ['baseline','block-upload','weaken','wrong-pool']){
  const r=await api('replay',{scenario});
  assert(r.cleanup && r.purged && r.records===3);
  assert.equal(r.verdict,scenario==='baseline'?'PASS':'FAIL');
  console.log(scenario,r.verdict,'as expected');
}
