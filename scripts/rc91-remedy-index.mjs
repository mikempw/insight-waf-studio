import {compareForecasts,inverseProof} from './rc91-review-baseline.mjs';
// Exact links to validate-only alternatives. The amended example has a
// different service design. A recorded result cannot establish live rollback.
import {readFileSync,writeFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {modeledBaseline} from '../public/merge-generator.mjs';
import historical from '../public/rc88-full-data.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
import {parts,profiles,readObservation,predict,comparePart} from './rc91-matrix.mjs';
import {selectCases} from '../test/ve-corpus.mjs';
import {adjustedExample} from '../public/rc91-remedies.mjs';
import matrix from '../public/rc91-matrix-data.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const file='test/rc91-ve-matrix-remedies.json';
const output='public/rc91-remedy-data.mjs';
const reviewed='d114b180e466e34b6e77433f789699871e898123bba6948c4dcc189a8ac54b53';
export async function remedyIndex(native=false){
 const raw=readFileSync(file,'utf8').replaceAll('\r\n','\n');
 assert.equal(hash(raw),reviewed);
 const record=await readObservation('remedies');
 const saved=JSON.parse(readFileSync('test/rc91-remedies-plan.json'));
 const current=await predict(['remedies'],native);
 // Preserve the pre-run engine identities and all scored outputs.
 assert.equal(saved.strict,'cea270f66610392fb6f3cbad05d1cfaf64cb3981e902c5766504b0568a866593');
 assert.equal(saved.worker,'eac493868a6c72e0fbee33b9939137ddbd625a70b86bc54364f124bd41746ebf');
 assert.equal(current.strict,matrix.activeStrictWorker);
 assert.deepEqual(current.profiles,saved.profiles);
 assert.deepEqual(compareForecasts(saved.results[0],current.results[0],record),[0,1].flatMap(side=>[...Array.from({length:44},(_,i)=>2*i+1),95,97].map(i=>[i,side])));
 const {counts,unknown,disagreements,strictConflicts}=comparePart(current.results[0],record);
 assert.deepEqual([unknown,disagreements,strictConflicts],[[],[],[]]);
 assert.equal(counts.ACCEPTED,100);
 const drift=[];
 for(const [i,row] of record.reports[0].entries()){
  const peer=record.reports[1][i];
  assert.deepEqual(row.slice(0,2),peer.slice(0,2));
  if(row[2]===peer[2])continue;
  assert.ok(i<88&&i%2===1&&row[1]==='MCPD_REJECTED');
  assert.deepEqual([row[2],peer[2]].sort(),['01020036','01020056']);
  drift.push(i);
 }
 assert.deepEqual(drift,[3,23,25,27,29,33,35,37,41,43,45,65,67,71,75,79,81,83,85]);
 const cases=selectCases('rc88-full-asm-remedies');
 const accepted=new Map();
 for(const [i,row] of cases.entries()){
  const [exit,decision]=record.reports[0][i];
  if(i%2)assert.ok(exit===1&&decision.endsWith('_REJECTED'));
  else{
   assert.deepEqual([exit,decision],[0,'ACCEPTED']);
   accepted.set(row.sha256,row.text);
  }
 }
 assert.equal(accepted.size,50);
 const links={},examples=[],lookup={},results=[];
 const worker=readFileSync('public/offline-worker.js','utf8').replaceAll('\r\n','\n');
 assert.equal(hash(worker),matrix.activeStrictWorker);
 const ctx={TextDecoder,TextEncoder,atob,postMessage:r=>ctx.tx=r};
 runInNewContext(worker,ctx);
 for(const [i,{sha256,text:change}] of cases.entries()){
  assert.ok(!historical.lookup[sha256]);
  const prior=matrix.lookup[sha256],row=[0];
  for(const [j,modules] of profiles.entries()){
   const [,native,...codes]=record.reports[j][i];
   const base=modeledBaseline(modules);
   ctx.tx=null;
   await ctx.onmessage({data:{mode:1,strict:true,target:matrix.version,base,change,network:''}});
   const tx=ctx.tx;
   assert.equal(tx.change_report.sha256.baseline,matrix.baselines[j]);
   assert.equal(tx.change_report.sha256.proposal,sha256);
   assert.equal(tx.status[0],current.results[0].rows[j].strict[i]);
   const warnings=[...new Set(Array.from(tx.findings,f=>f.code))];
   const tuple=[false,native,codes,tx.status,warnings,[],false];
   if(prior){
    assert.deepEqual(matrix.results[prior[j+1]],tuple);
   }else{
    row.push(results.length);
    results.push(tuple);
   }
  }
  if(!prior)lookup[sha256]=row;
 }
 assert.equal(Object.keys(lookup).length,91);
 for(const part of parts.filter(p=>!Number.isInteger(p))){
  for(const [ordinal,{text,sha256,index}] of selectCases('rc88-full-asm-'+part).entries()){
   const src=matrix.lookup[sha256];
   if(!src.slice(1).every((n,side)=>{
    const [template,native,,status]=matrix.results[n];
    const proof=inverseProof(part,ordinal);
    const replayed=status==='PASS'&&proof?.[0]===sha256&&(proof[2]&(1<<side));
    return !template&&native==='ACCEPTED'&&(status==='REVIEW'||replayed);
   }))continue;
   const alt=adjustedExample(text);
   if(!alt)continue;
   const digest=hash(alt.change);
   assert.notEqual(digest,sha256);
   assert.equal(accepted.get(digest),alt.change);
   links[sha256]=digest;
   const i=cases.findIndex(r=>r.sha256===digest);
   assert.ok(i>=0&&i%2===0);
   examples.push({part,index,original:text,broken:cases[i+1].text});

  }
 }
 assert.equal(Object.keys(links).length,18);
 assert.equal(new Set(Object.values(links)).size,16);
 const {version,build,finished,validationOnly,unchanged,deploymentEnabled}=record;
 const data={version,build,profiles,finished,validationOnly,unchanged,deploymentEnabled,receipt:reviewed,links,examples,lookup,results,
  baselines:matrix.baselines,worker:matrix.worker,times:[finished]};
 const source='// Generated by scripts/rc91-remedy-index.mjs. Paired forward results only.\nexport default '+JSON.stringify(data)+';\n';
 return {source,counts,links:Object.keys(links).length};
}
if(import.meta.main){
 const {source,counts,links}=await remedyIndex(process.argv.includes('--native'));
 if(process.argv.includes('--write'))writeFileSync(output,source);
 assert.equal(readFileSync(output,'utf8').replaceAll('\r\n','\n'),source);
 console.log({counts,links});
}
