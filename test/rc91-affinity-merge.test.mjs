import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {readObservation,predict,comparePart} from '../scripts/rc91-matrix.mjs';
import {affinityCases} from './rc91-affinity-cases.mjs';
import {checkAffinityReceipt} from './rc91-protocol-trial.mjs';
import {parseCorpus,prepareFull} from './ve-corpus.mjs';
import decisions from '../public/rc91-affinity-data.mjs';
const read=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');

test('fixed declarations reject arguments, reordered captures and missing post-checks',async()=>{
 await prepareFull();
 const cases=affinityCases();
 assert.throws(()=>affinityCases([]));
 const capture=cases.map(r=>r.sha256+' 0 ACCEPTED').join('\n')+'\nUNCHANGED\n';
 for(const mode of ['asm','apm']){
  const key='rc88-full-'+mode+'-affinity';
  assert.equal(parseCorpus(capture,key).rows.length,38);
  assert.throws(()=>parseCorpus(capture.replace('UNCHANGED',''),key));
  assert.throws(()=>parseCorpus(capture.replace(cases[0].sha256,cases[1].sha256),key));
 }
});

test('compare actual merge validation separately from the transaction parser and preserve both diagnostics',async()=>{
 const record=await readObservation('affinity');
 const raw=read('rc91-affinity-merge-plan.json');
 assert.equal(createHash('sha256').update(raw).digest('hex'),'99f3d4482049d420abf11f380f76790a6fe37cd2647d57b18ac267fbac1406c9');
 const initial=comparePart(JSON.parse(raw).results[0],record);
 assert.deepEqual(initial.disagreements.map(r=>r[2]),[12,34,35,12,34,35]);
 assert.deepEqual(initial.strictConflicts.map(r=>r[2]),[34,35,34,35]);
 const current=(await predict(['affinity'])).results[0];
 assert.deepEqual(comparePart(current,record),{
  counts:{ACCEPTED:20,MCPD_REJECTED:56},unknown:[],disagreements:[],strictConflicts:[]
 });
 const commands=checkAffinityReceipt(JSON.parse(read('rc91-ve-affinity.json')));
 for(const [p,report] of record.reports.entries()){
  const rows=new Map(affinityCases().map(({index,module})=>[module.split('/')[1],report[index]]));
  for(const [id,[,status,code]] of rows){
   const [,transaction,detail]=commands.reports[p].find(r=>r[0]===id);
   assert.equal(status,transaction,id);
   if(id==='fast-split')assert.deepEqual([code,detail],['01070288','01020066:3']);
   else assert.equal(code,detail?.split(':')[0],id);
   if(status!=='ACCEPTED')assert.equal(rows.get(decisions.repairs[id].alternative)[1],'ACCEPTED',id);
  }
 }
});
