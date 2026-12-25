import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {readReceipt} from '../scripts/rc91-review-baseline.mjs';
import {editInspector} from '../scripts/rc91-edit-replay.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';

const sha=s=>createHash('sha256').update(s).digest('hex');
test('repeat of 108 triples on both VEs retains every decision and the observed diagnostic changes',async()=>{
 const raw=readFileSync('test/rc91-ve-sslo-triples-repeat.json','utf8').replaceAll('\r\n','\n');
 assert.equal(sha(raw),'2dc7e4dba6ba48ff0cfffd537535ab15e52401b2af8e33ea857146809d6617bc');
 const prior=readReceipt('triples'),repeat=JSON.parse(raw);
 const {started,finished,reports,evidence}=repeat;
 assert.ok(started>prior.finished&&finished>started&&evidence!==prior.evidence);
 assert.deepEqual(repeat,{...prior,started,finished,reports,evidence});
 assert.deepEqual([repeat.version,repeat.build,repeat.validationOnly,repeat.unchanged,repeat.quarantines,
  repeat.rollbackVerified,repeat.deploymentEnabled],['17.5.1.6','0.0.25',true,true,2,false,false]);
 await prepareFull();
 const list=selectCases('rc88-full-asm-triples');
 assert.equal(sha(JSON.stringify(list.map(c=>sha(c.text)))),repeat.inputs);
 assert.deepEqual(reports.map(a=>a.length),[108,108]);
 assert.equal(list.length,108);
 const changes=[];
 const {inspect}=editInspector(process.platform==='linux'&&process.arch==='x64','merge');
 for(const [side,rows] of reports.entries()){
  let sslo=0;
  const base=modeledBaseline(repeat.profiles[side].modules);
  for(const [i,row] of rows.entries()){
   const old=prior.reports[side][i],proposal=list[i].text;
   assert.deepEqual(row.slice(0,2),old.slice(0,2));
   assert.equal(row[1]==='ACCEPTED',i%2===0);
   if(proposal.includes('sys provision sslo ')){
    assert.deepEqual(row,old);
    sslo++;
   }
   if(row[2]!==old[2]){
    assert.match(proposal,/pool \/Common\/rc91_missing /);
    assert.equal(row[1],'MCPD_REJECTED');
    changes.push([side,i,old[2],row[2]]);
    const bad=await inspect(base,proposal);
    assert.deepEqual([bad.status,bad.change_report.decision],['FAIL','BLOCK']);
    const repaired=list[i-1].text;
    assert.match(repaired,/ltm pool \/Common\/rc91_pool /);
    assert.doesNotMatch(repaired,/rc91_missing/);
    assert.deepEqual(rows[i-1],[0,'ACCEPTED']);
    assert.notEqual((await inspect(base,repaired)).status,'FAIL');
   }
  }
  assert.equal(sslo,18);
 }
 assert.deepEqual(changes,[[0,17,'01020036','01020056'],[1,17,'01020036','01020056'],
  [1,21,'01020056','01020036']]);
});
