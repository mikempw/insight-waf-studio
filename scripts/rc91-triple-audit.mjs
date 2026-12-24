// Reconcile the first 54 triples and six follow-on batches. This is an
// offline report. A missing receipt is pending and never scored as a pass.
import assert from 'node:assert/strict';
import {readFileSync,existsSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {verifyTriplePlan,comparePart,readObservation,predict,profiles} from './rc91-matrix.mjs';
import {selectCases} from '../test/ve-corpus.mjs';
import {coverageParts} from '../test/rc91-triple-coverage.mjs';
import {buildTriple} from '../public/rc91-triple-builder.mjs';

const hash=x=>createHash('sha256').update(x).digest('hex');
const read=name=>readFileSync('test/'+name+'.json','utf8').replaceAll('\r\n','\n');
const total=816;
const init=()=>({accepted:0,mcpd:0,syntax:0,input:0,strictPass:0,strictReview:0});
const outcomes={ACCEPTED:'accepted',MCPD_REJECTED:'mcpd',SYNTAX_REJECTED:'syntax',INPUT_REJECTED:'input'};
export async function tripleAudit(native=false){
 const first=read('rc91-triples-candidate'),rest=read('rc91-triple-coverage-plan');
 assert.equal(hash(first),'862f2bb892830313d823e2699c587189a943548da14b275924f95e1fed8a4b47');
 assert.equal(hash(rest),'ee014b735fc6208ef56c62b2d9adbdb1caeb56c35f7e988616034b690d484c5d');
 const saved=JSON.parse(rest);
 saved.results.unshift(JSON.parse(first).results[0]);
 const parts=['triples',...coverageParts];
 const current=await predict(parts,native);
 verifyTriplePlan(current,saved);
 const results=Object.fromEntries(profiles.map(key=>[key,init()]));
 const seen=new Set(),bytes=new Set(),evidence=new Set();
 const pending=[],diagnostics=[],pins={},mismatches=[];
 let checked=0,finish=0,index=0,shared=0;
 for(const plan of current.results){
  const {part}=plan;
  const path='rc91-ve-matrix-'+part;
  const rows=selectCases('rc88-full-asm-'+part);
  const observation=existsSync('test/'+path+'.json')?await readObservation(part):null;
  if(!observation)pending.push(part);
  else{
   assert.ok(observation.started>finish&&!evidence.has(observation.evidence));
   finish=observation.finished;
   evidence.add(observation.evidence);
   pins[part]=hash(read(path));
   const score=comparePart(plan,observation);
   mismatches.push(...score.disagreements,...score.unknown,...score.strictConflicts);
  }
  for(let k=0;k<rows.length;k+=2,index++){
   const key=rows[k].module.split('/')[0];
   const signature=key.split('+').sort().join('+');
   assert.ok(!seen.has(signature));
   seen.add(signature);
   if(rows[k+1].module.endsWith('/control-missing-tls'))shared++;
   for(const [offset,variant] of ['standard','control'].entries()){
    const row=rows[k+offset];
    assert.ok(!bytes.has(row.sha256));
    bytes.add(row.sha256);
    for(const [j,profile] of profiles.entries()){
     const draft=buildTriple({index,profile,variant});
     assert.equal(draft.key,key);
     assert.equal(draft.proposal,row.text);
     if(offset)assert.equal(draft.correction.proposal,rows[k].text);
     if(!observation)continue;
     const [exit,status,...codes]=observation.reports[j][k+offset];
     const strict=plan.rows[j].strict[k+offset];
     if(exit!==offset||!Object.hasOwn(outcomes,status)||(offset===0)!==(status==='ACCEPTED'))
      mismatches.push([part,profile,k+offset,status,variant]);
     else results[profile][outcomes[status]]++;
     if(!offset){
      assert.ok(['P','R'].includes(strict));
      results[profile][strict==='P'?'strictPass':'strictReview']++;
     }else assert.notEqual(strict,'P');
     const peer=observation.reports[1-j][k+offset].slice(2);
     if(j===0&&codes.join()!==peer.join())diagnostics.push({index,key,variant,codes,peer});
    }
   }
   if(observation)checked++;
  }
 }
 assert.equal(index,total);
 assert.equal(shared,35);
 return {source:'RECORDED_VERIFY_MERGE',planned:total,checked,unobserved:total-checked,
  observations:checked*4,results,sharedControlGroups:shared,diagnostics,pins,pending,mismatches,
  complete:pending.length===0&&mismatches.length===0,serviceTested:false,deploymentEnabled:false};
}
if(import.meta.main){
 const report=await tripleAudit(process.argv.includes('--native'));
 console.log(JSON.stringify(report,null,2));
 if(!report.complete)process.exitCode=1;
}
