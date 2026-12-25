import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {readObservation,predict,comparePart} from '../scripts/rc91-matrix.mjs';
import {editInspector} from '../scripts/rc91-edit-replay.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {dualCases} from './rc91-dual-cases.mjs';
import {checkDualReceipt} from './rc91-protocol-trial.mjs';
import {parseCorpus,prepareFull} from './ve-corpus.mjs';
import decisions from '../public/rc91-dual-data.mjs';
const read=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');

test('fixed priority declarations reject substitutions and incomplete receipts',async()=>{
 await prepareFull();
 const cases=dualCases();
 assert.throws(()=>dualCases([]));
 const capture=cases.map(r=>r.sha256+' 0 ACCEPTED').join('\n')+'\nUNCHANGED\n';
 for(const mode of ['asm','apm']){
  const key='rc88-full-'+mode+'-dual';
  assert.equal(parseCorpus(capture,key).rows.length,58);
  assert.throws(()=>parseCorpus(capture.replace('UNCHANGED',''),key));
  assert.throws(()=>parseCorpus(capture.replace(cases[0].sha256,cases[1].sha256),key));
 }
});

test('compare file forecasts directly to the two VE captures and check every paired alternative',async()=>{
 const record=await readObservation('dual');
 const {inspect}=editInspector(false,'merge');
 const raw=read('rc91-dual-merge-plan.json');
 assert.equal(createHash('sha256').update(raw).digest('hex'),'3501736da09e60e2911dde98fe53ccfdff7e4358a0ad9acc7aa403e142df87f7');
 const prior=comparePart(JSON.parse(raw).results[0],record);
 assert.equal(prior.disagreements.length,16);
 assert.equal(prior.strictConflicts.length,16);
 assert.equal(prior.unknown.length,2);
 const current=(await predict(['dual'])).results[0];
 assert.deepEqual(comparePart(current,record),{
  counts:{ACCEPTED:64,MCPD_REJECTED:48,SYNTAX_REJECTED:4},unknown:[],disagreements:[],strictConflicts:[]
 });
 const commands=checkDualReceipt(JSON.parse(read('rc91-ve-dual.json')));
 const sourceRepair={'domain-bits':'domain-net','domain-bare':'domain-host',
  wide:'source-host','zero-bits':'source-any','last-bits':'last-pair'};
 for(const [p,report] of record.reports.entries()){
  const cases=dualCases(),rows=new Map(cases.map(({index,module})=>[module.split('/')[1],report[index]]));
  for(const [id,[,status]] of rows){
   const tx=commands.reports[p].find(r=>r[0]===id);
   if(tx)assert.equal(status,tx[1],id);
   const index=cases.find(c=>c.module==='dual/'+id).index;
   if(/-(minimum-three|mixed|other-pool)$/.test(id)){
    assert.equal(status,'ACCEPTED');
    assert.equal(current.rows[p].strict[index],'P',id);
    const replay=await inspect(modeledBaseline(record.profiles[p].modules),cases[index].text);
    assert.equal(replay.rollback_gate.verified,true,id);
    assert.equal(replay.native_verified,false,id);
    assert.equal(replay.change_report.decision,'BLOCK',id);
    const code=id.endsWith('-minimum-three')?'POOL_PRIORITY_CAPACITY':'POOL_ADDRESS_FAMILY';
    assert.ok(replay.change_report.factors.some(f=>f.code===code&&f.points===80),id);
   }
   if(status==='ACCEPTED')continue;
   const [family,...kind]=id.split('-');
   const alt=tx?decisions.repairs[id].alternative:family+'-'+sourceRepair[kind.join('-')];
   assert.ok(rows.has(alt),id);
   assert.equal(rows.get(alt)[1],'ACCEPTED',id);
   assert.equal(current.rows[p].strict[index],'F',id);
   if(id.endsWith('-wide'))assert.deepEqual(report[index],[1,'SYNTAX_REJECTED']);
   if(id.endsWith('-source-other'))assert.deepEqual(report[index],[1,'MCPD_REJECTED','0107028c']);
  }
 }
});
