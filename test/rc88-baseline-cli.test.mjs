import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {chmodSync,linkSync,mkdtempSync,rmSync,symlinkSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {readCandidate,request88,response88} from '../scripts/rc88-recheck.mjs';
import {isInspection} from './rc57-authority.mjs';

test('paired baseline inspection accepts no user-provided device parameters or approval',()=>{
 const scope='baseline-rc88';
 assert.equal(isInspection('baseline88'),true);
 const frames=request88(scope).trim().split('\n').map(line=>JSON.parse(line));
 const name='bigip_lab_baseline_rc88';
 assert.deepEqual(frames.at(-1).params,{name,arguments:{}});
 const record={result:'OBSERVED',purpose:'paired-baseline',status:'HOLD',validationOnly:true,
  unchanged:true,quarantines:2,reentryAuthorized:false,deploymentEnabled:false,rollbackVerified:false};
 const encode=value=>[ {id:0,result:{protocolVersion:'2025-11-25'}},
  {id:2,result:{tools:[{name,inputSchema:{type:'object',properties:{},additionalProperties:false}}]}},
  {id:3,result:{isError:false,content:[{type:'text',text:JSON.stringify(value)}]}}
 ].map(r=>JSON.stringify({...r,jsonrpc:'2.0'})).join('\n');
 assert.deepEqual(response88(scope,encode(record)),record);
 for(const change of [{purpose:'ve-merge'},{status:'READY'},{rollbackVerified:true},{reentryAuthorized:true},
   {deploymentEnabled:true},{quarantines:0},{unchanged:false}])
  assert.throws(()=>response88(scope,encode({...record,...change})));
});

test('archive pin requires exact bytes in a private regular file',{skip:process.platform!=='linux'},t=>{
 const root=mkdtempSync(join(tmpdir(),'rc88-candidate-'));
 t.after(()=>rmSync(root,{recursive:true,force:true}));
 const path=join(root,'receipt.json'),raw='{"status":"HOLD"}';
 const sha=text=>createHash('sha256').update(text).digest('hex');
 const read=()=>readCandidate(path,sha(raw));
 writeFileSync(path,raw,{mode:0o600});
 assert.deepEqual(read(),JSON.parse(raw));
 assert.throws(()=>readCandidate(path,sha('wrong')));
 symlinkSync(path,path+'.symlink');
 assert.throws(()=>readCandidate(path+'.symlink',sha(raw)));
 chmodSync(path,0o640);assert.throws(read);chmodSync(path,0o600);
 writeFileSync(path,raw+'\n');
 assert.throws(read);
 assert.throws(()=>readCandidate(path,sha(raw+'\n')));
 writeFileSync(path,raw);
 linkSync(path,path+'.link');assert.throws(read);
});

test('baseline display and release snapshot cannot confer recovery or device access',async()=>{
 const {default:receipt}=await import('./rc88-baseline-live.json',{with:{type:'json'}});
 const {baselineObservedAt}=await import('../public/readiness.mjs');
 assert.equal(receipt.finished,baselineObservedAt);
 assert.equal(receipt.status,'HOLD');
 assert.equal(receipt.stateMatched,true);
 assert.equal(receipt.scopedBaselineMatched,true);
 assert.equal(receipt.historicalBaselineMatched,false);
 assert.equal(receipt.quarantines,2);
 assert.deepEqual(receipt.profiles.map(p=>[p.modules,p.reason]),[
  ['asm,ltm','SOFTWARE_UPDATE_STATUS_ONLY'],['apm,ltm','RAW_MATCH']]);
 for(const field of ['historicalRecoveryVerified','exclusiveWriterProven','serviceRecoveryVerified',
  'rollbackVerified','reentryAuthorized','deploymentEnabled'])assert.equal(receipt[field],false);
 for(const field of ['stateDigest','challenge','samples','targets','host'])assert.ok(!(field in receipt));
});

test('current validation observations agree with each other and retain both historical holds',async()=>{
 const {default:{receipt:r,progress:p}}=await import('./rc88-native-baseline.json',{with:{type:'json'}});
 const {default:access}=await import('./rc88-native-inverse-4.json',{with:{type:'json'}});
 assert.ok(access.finished<r.started&&r.started<r.finished);
 assert.equal(r.archived,false);
 assert.equal(r.quarantines,2);
 assert.equal(r.stateMatched,true);
 assert.equal(r.scopedBaselineMatched,true);
 assert.equal(r.historicalBaselineMatched,false);
 assert.deepEqual(r.profiles,['asm,ltm','apm,ltm'].map(modules=>({modules,reason:'SOFTWARE_UPDATE_STATUS_ONLY'})));
 assert.equal(p.next,'backups');
 assert.deepEqual(p.steps.map(s=>s.state),['EVIDENCED','EVIDENCED','REQUIRED','WAITING','WAITING','WAITING','WAITING']);
 for(const report of [p,r]){
  assert.equal(report.status,'HOLD');
  for(const key of ['historicalRecoveryVerified','exclusiveWriterProven','rollbackVerified',
   'serviceRecoveryVerified','reentryAuthorized','deploymentEnabled'])assert.equal(report[key],false);
 }
});
