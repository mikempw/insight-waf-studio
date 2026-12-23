import {test} from 'node:test';
import assert from 'node:assert/strict';
import {chmodSync,mkdirSync,mkdtempSync,realpathSync,rmSync,utimesSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {networkCases82,suite82} from './rc82-network.mjs';
import {additionCases82,additionSuite82} from './rc82-additions.mjs';
import {project86,collect86} from '../scripts/rc86-evidence.mjs';
import {parseCorpus,selectCases} from './ve-corpus.mjs';
import {cases86} from './rc86-cases.mjs';
import {reviewRun} from '../public/readiness.mjs';
import previous from './rc82-live.json' with {type:'json'};
import drift from './rc73-live.json' with {type:'json'};

function syntheticMerge(scope){
 const transcript=selectCases(scope).map(r=>r.sha256+' 0 ACCEPTED').concat('UNCHANGED').join('\n');
 return {...parseCorpus(transcript,scope),rollbackVerified:false,deploymentEnabled:false};
}
const example={before:drift,report:syntheticMerge('rc86-asm'),after:structuredClone(drift)};

test('a complete dry run cannot become a recovery or re-entry decision',()=>{
 const at=Date.parse(previous.recordedAt)+1000;
 const result=project86(previous,example,at);
 assert.equal(result.review.accepted,69);
 assert.deepEqual(result.review.rows.map(r=>r.sha256),cases86().map(c=>c.sha256));
 assert.equal(result.review.differentProvisioning,32);
 assert.equal(result.review.historicalRecoveryVerified,false);
 assert.equal(result.review.reentryAuthorized,false);
 assert.equal(result.deploymentEnabled,false);
 assert.equal(result.rollbackVerified,false);
 assert.equal(result.runtimeRestorations,0);
 assert.throws(()=>project86(previous,example,at-1001));
 for(const change of [
  x=>x.report.rows.pop(),x=>x.report.rows.reverse(),
  x=>x.report.rows[2].status='MCPD_REJECTED',x=>x.report.rows[10].sha256='0'.repeat(64),
  x=>x.report.provisioned.push('gtm'),x=>x.report.unchanged=false,x=>x.report.rollbackVerified=true,
  x=>x.before.profiles[0].historicalBaselineMatched=true,x=>x.after.quarantines=0,
  x=>x.after.deploymentEnabled=true,x=>delete x.after
 ]){
  const sample=structuredClone(example);
  change(sample);
  assert.throws(()=>project86(previous,sample,at));
 }
});

test('the shipped release summary matches the ordered VE receipts',async()=>{
 const {default:live}=await import('./rc86-live.json',{with:{type:'json'}});
 const {review,recordedAt,version,build,merge,batches,negativeControls}=live;
 assert.deepEqual(project86({...previous,recordedAt:live.transactionReceiptAt},example,Date.parse(recordedAt)),live);
 assert.deepEqual(review.rows,cases86().map(({index,sha256})=>({index,sha256,status:'ACCEPTED',exit:0,codes:[]})));
 assert.deepEqual(reviewRun,{recordedAt,version,build,declarations:merge.length,batches,negativeControls,
  review:{accepted:review.accepted,differentProvisioning:review.differentProvisioning}});
 assert.deepEqual(live.merge,previous.merge);
 assert.deepEqual(live.suites,previous.suites);
 assert.equal(live.rollbackVerified,false);
 assert.equal(live.deploymentEnabled,false);
 assert.equal(review.historicalRecoveryVerified,false);
 assert.equal(review.reentryAuthorized,false);
 assert.equal(review.unchanged,true);
});

test('a matching row count cannot conceal a different suite, task, authority or receipt window',()=>{
 const start=Date.parse(previous.recordedAt);
 for(const change of [
  x=>x.suites.reverse(),x=>x.merge.reverse(),x=>x.merge[0].tasks.pop(),
  x=>x.merge[0].sha256='f'.repeat(64),x=>x.runtimeRestorations=1,
  x=>x.reentryAuthorized=true,x=>x.validationOnly=1,x=>x.recordedAt=x.recordedAt.replace('Z','+00:00'),
  x=>x.recordedAt='invalid',x=>delete x.rollbackVerified
 ]){
  const altered=structuredClone(previous);
  change(altered);
  assert.throws(()=>project86(altered,example,start+1));
 }
 assert.throws(()=>project86(previous,example,start+3600001));
});

test('all seven compact receipts must be private, recent and ordered',{skip:process.platform!=='linux'},t=>{
 const root=mkdtempSync(join(realpathSync(tmpdir()),'rc86-evidence-'));
 t.after(()=>rmSync(root,{recursive:true,force:true}));
 const dirs=['merge','network','additions','review'].map(name=>{
  const dir=join(root,name);
  mkdirSync(dir,{mode:0o700});
  return dir;
 });
 const files=[];
 const start=Math.floor(Date.now()/1000)-10;
 const save=(dir,name,data)=>{
  const path=join(dir,name);
  writeFileSync(path,JSON.stringify(data),{mode:0o600,flag:'wx'});
  const when=start+files.length;
  utimesSync(path,when,when);
  files.push(path);
 };
 for(const profile of previous.profiles){
  save(dirs[0],'merge-'+profile+'.json',syntheticMerge('rc82-'+profile.split(',')[0]));
 }
 for(const [dir,suite,rows] of [[dirs[1],suite82,networkCases82()],[dirs[2],additionSuite82,additionCases82()]]){
  for(const modules of previous.profiles){
   save(dir,'editor-'+modules+'.json',{result:'OBSERVED',version:previous.version,build:previous.build,modules,
    risk:'REVIEW',explicitTag:'TAG_01070061',suite,accepted:rows.map(c=>c.id+'/'+c.stage),
    unchanged:true,outcome:'VALIDATED_ONLY',rollbackVerified:false,deploymentEnabled:false});
  }
 }
 save(dirs[3],'results.json',example);
 const now=(start+10)*1000;
 assert.equal(collect86(dirs,now).review.accepted,69);
 for(const path of files){
  chmodSync(path,0o640);
  assert.throws(()=>collect86(dirs,now));
  chmodSync(path,0o600);
 }
 assert.throws(()=>collect86(dirs,now+3600001));
 assert.throws(()=>collect86([dirs[0],dirs[1],dirs[1],dirs[3]],now));
 utimesSync(files[6],start+4,start+4);
 assert.throws(()=>collect86(dirs,now));
});
