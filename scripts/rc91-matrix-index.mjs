// Publish only validated, complete, paired observations. Never infer an
// appliance result for an edited fixture or a different inventory.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {parts,profiles,readObservation,comparePart,predict} from './rc91-matrix.mjs';
import {selectCases} from '../test/ve-corpus.mjs';
import {workerBytes} from '../test/rc88-cross-trial.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import previous from '../public/rc88-full-data.mjs';
const hash=data=>createHash('sha256').update(data).digest('hex');
export const receiptSum=()=>hash(parts.map(part=>readFileSync('test/rc91-ve-matrix-'+part+'.json','utf8').replaceAll('\r\n','\n')).join(''));
export const reviewed='f69a4c0c42265e911ffe25fc5af57fb7d45a79bebcbe2786450563ebebda4f3e';
export async function generate(native=false){
 assert.equal(receiptSum(),reviewed,'Review the paired results before publishing');
 const current=await predict(parts,native);
 const src=workerBytes(),worker=hash(src);
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.tx=r};
 runInNewContext(src,ctx);
 const baselines=profiles.map(p=>hash(modeledBaseline(p)));
 assert.deepEqual(profiles,previous.profiles);
 assert.deepEqual(baselines,previous.baselines);
 assert.equal(worker,previous.worker);
 const {version,build}=previous;
 const seen=new Set(),lookup=new Map(),table=new Map(),times=[],changes={};
 for(const [group,forecast] of current.results.entries()){
  const {part}=forecast;
  const record=await readObservation(part);
  assert.equal(record.version,version);
  assert.equal(record.build,build);
  assert.equal(record.worker,worker);
  assert.ok(!seen.has(record.evidence));
  seen.add(record.evidence);
  const {unknown,disagreements}=comparePart(forecast,record);
  assert.deepEqual(unknown,[]);
  assert.deepEqual(disagreements,[]);
  times.push(record.finished);
  const fixtures=selectCases('rc88-full-asm-'+part);
  for(const [i,{text:change,sha256}] of fixtures.entries()){
   const tuple=[group],old=previous.lookup[sha256];
   assert.equal(hash(change),sha256);
   assert.equal(!!old,Number.isInteger(part));
   if(old)assert.equal(old[0],part);
   for(const [p,modules] of profiles.entries()){
    const [,result,...codes]=record.reports[p][i];
    const strict=record.predictions[p][i];
    if(old){
     const [template,original,earlier,status]=previous.results[old[p+1]];
     assert.equal(result,original);
     assert.equal(status,strict);
     if(codes.join()!==earlier.join()){
      assert.equal(template,false);
      assert.equal(result,'MCPD_REJECTED');
      assert.deepEqual([...codes,...earlier].sort(),['01020036','01020056']);
      const number=fixtures[i].index;
      assert.ok([267,928].includes(number));
      const fix=fixtures.findIndex(r=>r.index===number-2);
      assert.ok(fix>=0);
      const repaired=fixtures[fix].text;
      assert.notEqual(repaired,change);
      if(number===267)assert.equal(repaired,change.replace('pool /Common/qa_absent ','pool /Common/qa_pool '));
      else assert.equal(repaired.replace(/^ltm pool \/Common\/qa_origin .* monitor \/Common\/https }\n/m,''),change);
      for(const rows of record.reports)assert.deepEqual(rows[fix],[0,'ACCEPTED']);
      changes[sha256+'-'+p]=[codes[0],fixtures[fix].index];
     }
     continue;
    }
    assert.ok(!change.includes('@EPHEMERAL@'));
    const base=modeledBaseline(modules);
    ctx.tx=null;
    await ctx.onmessage({data:{mode:1,target:version,network:'',base,change,strict:true}});
    const {tx}=ctx;
    assert.equal(tx.change_report.sha256.proposal,sha256);
    assert.equal(tx.change_report.sha256.baseline,baselines[p]);
    assert.equal(tx.status,strict);
    const warnings=[...new Set(Array.from(tx.findings,r=>r.code))];
    const key=JSON.stringify([false,result,codes,strict,warnings,[],false]);
    if(!table.has(key))table.set(key,table.size);
    tuple.push(table.get(key));
   }
   if(!old){
    assert.ok(!lookup.has(sha256)&&tuple.length===3);
    lookup.set(sha256,tuple);
   }
  }
 }
 assert.equal(lookup.size,636);
 const data={version,build,worker,profiles,baselines,times,changes,
  results:[...table.keys()].map(k=>JSON.parse(k)),lookup:Object.fromEntries(lookup)};
 return '// Generated from paired validation-only receipts by scripts/rc91-matrix-index.mjs.\nexport default '+JSON.stringify(data)+';\n';
}
if(import.meta.main){
 const file='public/rc91-matrix-data.mjs';
 const text=await generate(process.argv.includes('--native'));
 if(process.argv.includes('--write'))writeFileSync(file,text);
 else assert.equal(readFileSync(file,'utf8').replaceAll('\r\n','\n'),text);
}
