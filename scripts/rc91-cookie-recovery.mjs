import {cookieBatches} from '../test/rc91-cookie-batches.mjs';
import {dualUndo,dualTls} from '../test/rc29-network.mjs';
import {labBase} from '../public/rc91-tmsh.mjs';
import {editInspector} from './rc91-edit-replay.mjs';
import {forecastCookieBatches} from './rc91-cookie-batches.mjs';
import {cookieIndex} from './rc91-cookie-index.mjs';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';

const sha=s=>createHash('sha256').update(s).digest('hex');
const read=file=>readFileSync(file,'utf8').replaceAll('\r\n','\n');

export async function auditCookieBatches(native=false){
 const {inspect}=editInspector(native);
 const {data}=cookieIndex();
 const vectors=cookieBatches(),plan=await forecastCookieBatches(native);
 assert.equal(data.vectorDigest,plan.vectorDigest);
 const raw=read('test/rc91-fpcookie-plan.json');
 assert.equal(sha(raw),'71d3702924f13cf6d6d2ddeb49b8f80881d751f40b97b9f60b6e9f3dc36ffe98');
 const prior=JSON.parse(raw);
 assert.equal(prior.vectorDigest,plan.vectorDigest);
 const metrics={accepted:0,rejected:0,abstained:0,originalErrors:0,restored:0,omissions:0,premature:0,wrongTargets:0};
 for(const [i,{id,commands}] of vectors.entries()){
  const change=commands.join('\n'),key=sha(change);
  const [name,count,outcome]=data.rows[key];
  assert.equal(id,name);assert.equal(count,commands.length);
  const initial=prior.rows[i];
  assert.equal(initial.proposal,key);
  const expected=outcome==='A'?'ACCEPTANCE_POSSIBLE':'REJECTION_RISK';
  if(initial.prediction==='UNKNOWN')metrics.abstained+=2;
  else if(initial.prediction!==expected)metrics.originalErrors+=2;
  const current=plan.rows[i];
  assert.equal(current.proposal,key);
  assert.equal(current.prediction,expected,id);
  if(outcome==='R'){
   assert.notEqual(current.status,'PASS',id);
   metrics.rejected+=2;
   continue;
  }
  metrics.accepted+=2;
  const tx=await inspect(labBase,change);
  assert.equal(tx.status,'PASS',id);
  const undo=tx.generated_rollback.script;
  assert.ok(undo,id);
  const restored=await inspect(labBase,change,undo);
  assert.ok(restored.manual_rollback.matches_baseline&&restored.rollback_gate.verified,id);
  metrics.restored++;
  const lines=undo.trimEnd().split('\n');
  for(const [index,line] of lines.entries()){
   const rest=lines.filter((_,j)=>j!==index);
   if(!rest.length){
    const wrong=await inspect(labBase,change,line+'_other');
    assert.ok(!wrong.rollback_gate.verified&&!wrong.manual_rollback.matches_baseline,id);
    metrics.wrongTargets++;
    continue;
   }
   const partial=await inspect(labBase,change,rest.join('\n'));
   assert.ok(!partial.rollback_gate.verified&&!partial.manual_rollback.matches_baseline,id);
   metrics.omissions++;
   if(line.startsWith('delete ltm persistence cookie ')&&lines.length>1){
    const early=await inspect(labBase,change,[line,...rest].join('\n'));
    assert.ok(!early.rollback_gate.verified&&!early.manual_rollback.matches_baseline,id);
    metrics.premature++;
   }
  }
 }
 const [create,edit,good]=vectors.find(v=>v.id==='rename-restore').commands;
 const bad=vectors.find(v=>v.id==='rename-wrong').commands[2];
 const baseline=labBase+create.replace('create ','').replace(' defaults-from',' { defaults-from')+' }\n';
 for(const [inverse,valid] of [[undefined,true],[good,true],[bad,false]]){
  const result=await inspect(baseline,edit,inverse);
  assert.equal(result.rollback_gate.verified,valid);
  assert.equal((inverse?result.manual_rollback:result.generated_rollback).matches_baseline,valid);
  if(!valid)assert.ok(result.findings.some(f=>f.code==='ROLLBACK_INCOMPLETE'));
 }
 assert.deepEqual(vectors[0].commands,dualTls);
 assert.deepEqual(vectors[1].commands,[...dualTls,...dualUndo]);
 const archive=read('test/rc30-combined-traffic.json');
 assert.equal(sha(archive),'64ce196d987a0e8593227c38f0f2fa2c2be6e8180441aa11acc616c9df8d3e27');
 const {combined}=JSON.parse(archive);
 assert.deepEqual(combined.samples,['DNS_PASS 8\nAFFINITY 2 24']);
 assert.equal(combined.proposalVerified,false);
 return {...metrics,wrongOffsetBlocked:true,trafficBound:false,deploymentEnabled:false};
}
if(import.meta.main)console.log(await auditCookieBatches(process.argv.includes('--native')));
