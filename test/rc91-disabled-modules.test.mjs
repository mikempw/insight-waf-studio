// Replay only existing inputs. The disabled baselines here are synthetic.
// The paired observations describe the original inventories exclusively.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {start,readReceipt} from '../scripts/rc91-review-baseline.mjs';
import {editInspector} from '../scripts/rc91-edit-replay.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {boundMergeRecovery} from '../public/rollback-evidence.mjs';

const digest=s=>createHash('sha256').update(s).digest('hex');
const native=process.env.RC91_NATIVE_REPLAY==='1';
const {inspect}=editInspector(native,'merge');

async function checkDisabled(base,change,mod,script){
 const disabled=base.replace('provision '+mod+' { level nominal','provision '+mod+' { level none');
 assert.notEqual(disabled,base);
 const tx=await inspect(disabled,change,script);
 assert.deepEqual([tx.status,tx.rollback_gate.verified,tx.change_report.decision,tx.native_verified],
  ['REVIEW',false,'BLOCK',false],digest(change));
 assert.ok(tx.findings.some(f=>f.code==='MODULE_DISABLED'&&f.level==='REVIEW'&&
  f.object.startsWith(mod==='ltm'?'ltm ':'ltm virtual ')));
 assert.equal(tx.generated_rollback.script,undefined);
 assert.equal(await boundMergeRecovery(tx,disabled,change),false);
 if(script!==undefined)assert.equal(tx.rollback_gate.source,'supplied');
}

function supplemental(change){
 const mods=['asm','ltm'];
 for(const [kind,name] of [['gtm ','gtm'],['security firewall ','afm'],['apm ','apm'],
  ['ltm profile analytics ','avr'],['ltm lsn-pool ','cgnat'],['security anti-fraud ','fps'],
  ['pem policy ','pem'],['apm url-filter ','swg']]){
  if(change.startsWith(kind)||change.includes('\n'+kind))mods.push(name);
 }
 return modeledBaseline(mods.join(','));
}

test('a disabled module cannot inherit a verified rollback from the original inventory',async()=>{
 await prepareFull();
 const seen=new Set(),counts={original:0,supplemental:0,websecurity:0};
 for(const {part} of start.results){
  const files=selectCases('rc88-full-asm-'+part),record=readReceipt(part);
  assert.deepEqual(files,selectCases('rc88-full-apm-'+part));
  assert.equal(record.inputs,digest(JSON.stringify(files.map(r=>digest(r.text)))));
  assert.deepEqual(record.profiles.map(p=>p.modules),['asm,ltm','apm,ltm']);
  assert.deepEqual([record.validationOnly,record.unchanged,record.rollbackVerified],[true,true,false]);
  for(const [i,{text,sha256}] of files.entries()){
   if(seen.has(sha256)||text.includes('@EPHEMERAL@')||!/^ltm /m.test(text))continue;
   if(!record.reports.every(side=>side[i][1]==='ACCEPTED'))continue;
   seen.add(sha256);
   assert.equal(sha256,digest(text));
   let held=false;
   for(const {modules} of record.profiles){
    const base=modeledBaseline(modules);
    const nominal=await inspect(base,text);
    assert.ok(['PASS','REVIEW'].includes(nominal.status));
    if(nominal.status==='REVIEW'){held=true;continue;}
    assert.equal(nominal.rollback_gate.verified,true);
    await checkDisabled(base,text,'ltm');
    counts.original++;
   }
   if(!held||!/^(gtm |security firewall )/m.test(text))continue;
   const base=supplemental(text);
   const tx=await inspect(base,text);
   if(tx.status!=='PASS')continue;
   const script=tx.generated_rollback.script;
   assert.equal(tx.rollback_gate.verified,true);
   await checkDisabled(base,text,'ltm');
   await checkDisabled(base,text,'ltm',script);
   counts.supplemental++;
   if(text.includes('/Common/websecurity ')&&!/^asm policy /m.test(text)){
    await checkDisabled(base,text,'asm');
    await checkDisabled(base,text,'asm',script);
    counts.websecurity++;
   }
  }
 }
 // Include the cases the prior release already held, alongside its false passes.
 assert.deepEqual(counts,{original:5655,supplemental:668,websecurity:18});
});
