import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {randomUUID,randomBytes} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {sha,writePrivate} from '../lib/rc88-saved-config.mjs';
import {checkpointFile} from '../lib/rc91-paired-checkpoint.mjs';
import {copyScript} from './rc92-copy.mjs';
import {checkCopyReference,maintenanceReference,maintenanceFile} from '../lib/rc91-maintenance.mjs';
import {bindingScript,metadataScript,parseSSLPair,verifyMaintenance} from './rc91-maintenance.mjs';
import {request88} from '../scripts/rc88-recheck.mjs';
import {isInspection} from './rc57-authority.mjs';
import {requireMatch} from './rc91-local-admission.mjs';

test('maintenance references require the unchanged predecessor, both raw targets, layout and metadata',{skip:process.platform!=='linux'},()=>{
 const dir=mkdtempSync(tmpdir()+'/rc91-maintenance-');
 try{
  const parent=dir+'/'+checkpointFile,child=dir+'/'+maintenanceFile;
  const prior=randomBytes(64),key=randomBytes(32),metadata=sha('ssl'),layout=sha('layout');
  writePrivate(parent,prior);
  function sample(t){
   const result={started:t,finished:t+100};
   return {result,checkpointDigest:sha(prior),current:{...result,binding:sha('pair'),
    challenges:[randomUUID(),randomUUID()],targets:[0,1].map(i=>({
     identity:sha('host'+i),snapshot:sha('full'+i),readback:sha('listing'+i)}))}};
  }
  const initial=sample(1),next=sample(500);
  const compare=(x=next,l=layout,m=metadata,k=key)=>maintenanceReference(dir,k,x,l,m,false,1000);
  assert.throws(()=>compare());
  const ref=maintenanceReference(dir,key,initial,layout,metadata,true,1000);
  assert.deepEqual(compare(),ref);
  assert.throws(()=>maintenanceReference(dir,key,next,layout,metadata,true,1000));
  const clone=sample(500);
  clone.current.targets[1].snapshot=sha('copy');
  const probe=(x=clone,l=layout,m=metadata)=>checkCopyReference(dir,key,x,l,m,1000);
  assert.deepEqual(probe(),{...ref,copyOnly:true});
  assert.throws(()=>compare(clone));
  assert.throws(()=>probe(next));
  const update=structuredClone(clone);
  update.result.profiles=[{drift:'SOFTWARE_UPDATE_STATUS_ONLY'}];
  update.peerBeforeStatus=structuredClone(update.current.targets[0]);
  Object.assign(update.current.targets[0],{snapshot:sha('status'),readback:sha('diagnosed')});
  assert.deepEqual(probe(update),{...ref,copyOnly:true});
  assert.throws(()=>compare(update));
  for(const field of ['identity','snapshot','readback']){
   const bad=structuredClone(update);
   bad.peerBeforeStatus[field]=sha('unrelated');
   assert.throws(()=>probe(bad));
  }
  update.result.profiles[0].drift='UNEXPLAINED_DRIFT';
  assert.throws(()=>probe(update));
  assert.throws(()=>probe(clone,sha('other')));
  assert.throws(()=>probe(clone,layout,sha('other')));
  for(const i of [0,1])for(const k of ['identity','readback',...(i?[]:['snapshot'])]){
   const bad=structuredClone(clone);
   bad.current.targets[i][k]=sha('other');
   assert.throws(()=>probe(bad));
  }
  assert.throws(()=>compare(initial));
  assert.throws(()=>compare(next,sha('new')));
  assert.throws(()=>compare(next,layout,sha('new')));
  assert.throws(()=>compare(next,layout,metadata,randomBytes(32)));
  for(const i of [0,1])for(const field of ['identity','snapshot','readback']){
   const x=sample(500);x.current.targets[i][field]=sha('changed');
   assert.throws(()=>compare(x));
  }
  assert.ok(readFileSync(parent).equals(prior));
  writeFileSync(parent,randomBytes(64));assert.throws(()=>compare());
  writeFileSync(parent,prior);assert.deepEqual(compare(),ref);
  const raw=readFileSync(child);
  assert.ok(!raw.includes(metadata));
  raw[raw.length-1]^=1;writeFileSync(child,raw);assert.throws(()=>compare());
 }finally{rmSync(dir,{recursive:true,force:true})}
});
test('closed validation tools cannot commit, accept supplied commands, or report live recovery',()=>{
 const snapshot='17.5.1.6 0.0.25 nominal Standalone'+(' '+'a'.repeat(64)).repeat(3);
 for(const mode of ['postcapture','postcompare','postssl','postcapacity','postprovision','postheld','postfixes']){
  const request=JSON.parse(request88(mode+'-rc91').trim().split('\n').at(-1));
  assert.deepEqual(request.params,{name:'bigip_lab_'+mode+'_rc91',arguments:{}});
  assert.ok(isInspection(mode+'91'));
 }
 const script=bindingScript(snapshot);
 assert.deepEqual(script.match(/submit cli transaction[^']*/g),['submit cli transaction validate-only']);
 assert.ok(script.includes('cert-key-chain replace-all-with { studio91 { cert $cert key $key passphrase ${fields[$index]} } }'));
 assert.match(script,/for index in 2 3/);
 assert.ok(script.includes('for value in (a["passphrase"],b["passphrase"])'));
 assert.ok(!metadataScript().includes('print(value)'));
 assert.ok(!script.includes(snapshot));
 assert.match(script,/send_line 'delete cli transaction'/);
 assert.doesNotMatch(script,/save sys|load sys|commit cli/);
 assert.doesNotMatch(metadataScript(),/transaction/);
 assert.throws(()=>bindingScript(snapshot+"';exit"));
 if(process.platform==='linux')for(const input of [script,metadataScript()])assert.equal(spawnSync('bash',['-n'],{input}).status,0);
 const start='PTY '+snapshot+'\n';
 assert.deepEqual(parseSSLPair(start+'CLEAN\nCLEAN\n',snapshot),['VALIDATED_DISCARDED','VALIDATED_DISCARDED']);
 assert.deepEqual(parseSSLPair(start+'REJECTED 01070313:3\nCLEAN\n',snapshot),['REJECTED 01070313:3','VALIDATED_DISCARDED']);
 for(const bad of ['CLEAN','CLEAN\n','CLEAN\nextra\n','UNKNOWN\n','CLEAN\nCLEAN\nCLEAN\n','CLEAN\\nCLEAN\\n'])
  assert.throws(()=>parseSSLPair(start+bad,snapshot));
 const report=JSON.parse(readFileSync(new URL('rc91-ve-disk-readback.json',import.meta.url)));
 Object.assign(report,{purpose:'postcompare',maintenance:{capturedAt:report.started-1,comparison:'MATCH',
  layoutMatched:true,metadataMatched:true,passphraseRepresentationDifferent:true,sslBinding:null,serviceVerified:false}});
 verifyMaintenance(report,'postcompare');
 assert.throws(()=>verifyMaintenance({...report,independentApprovalRequired:undefined},'postcompare'));
 const full=JSON.parse(readFileSync(new URL('rc91-ve-provision-check.json',import.meta.url)));
 verifyMaintenance({...report,purpose:'postprovision',reports:full.reports,provisioned:false,licenseVerified:false},'postprovision');
 assert.throws(()=>verifyMaintenance({...report,purpose:'postcapacity',reports:full.reports,provisioned:false,licenseVerified:false},'postcapacity'));
 const capacity=JSON.parse(readFileSync(new URL('rc91-ve-capacity-check.json',import.meta.url)));
 verifyMaintenance({...report,purpose:'postcapacity',reports:capacity.reports,provisioned:false,licenseVerified:false},'postcapacity');
 assert.throws(()=>requireMatch({result:report}));
 for(const patch of [{metadataMatched:false},{serviceVerified:true},{layoutMatched:false},{comparison:'PENDING'},
  {capturedAt:report.started},{sslBinding:'VALIDATED_DISCARDED'},{passphraseRepresentationDifferent:false}])
  assert.throws(()=>verifyMaintenance({...report,maintenance:{...report.maintenance,...patch}},'postcompare'));
 assert.throws(()=>verifyMaintenance({...report,checkpoint:{...report.checkpoint,capturedAt:report.checkpoint.capturedAt+1}},'postcompare'));
 for(const k of ['deploymentEnabled','reentryAuthorized','rollbackVerified','deviceWritesEnabled'])
  assert.throws(()=>verifyMaintenance({...report,[k]:true},'postcompare'));
});

test('a missing or rejected encrypted binding cannot become a paired SSL pass',()=>{
 const report=JSON.parse(readFileSync(new URL('rc91-ve-disk-readback.json',import.meta.url)));
 const accepted='VALIDATED_DISCARDED',declined='REJECTED 01070313:3';
 const inspect=(savedAndRunning,sslBinding)=>verifyMaintenance({...report,purpose:'postssl',
  maintenance:{capturedAt:report.started-1,comparison:'MATCH',layoutMatched:true,metadataMatched:true,
   passphraseRepresentationDifferent:true,sslBinding,savedAndRunning,serviceVerified:false}},'postssl');
 assert.equal(inspect([accepted,accepted],accepted).deploymentEnabled,false);
 assert.equal(inspect([declined,declined],declined).rollbackVerified,false);
 assert.equal(inspect([declined,accepted],'INCONCLUSIVE').status,'HOLD');
 for(const invalid of [[],[accepted],[accepted,declined],[declined,accepted],['unknown','unknown'],
  [accepted,accepted,accepted],[accepted,accepted+' ']])assert.throws(()=>inspect(invalid,accepted));
});

test('the installed VE rejected the omission and accepted both encrypted settings only for validation',async()=>{
 const {sslObservations}=await import('../scripts/rc91-maintenance-review.mjs');
 const {base,negative,paired}=sslObservations();
 for(const r of [base,negative,paired]){
  assert.equal(r.maintenance.comparison,'MATCH');
  assert.equal(r.checkpoint.comparison,'DRIFT');
  assert.equal(r.maintenance.serviceVerified,false);
  assert.equal(r.quarantines,2);
  assert.equal(r.deploymentEnabled,false);
  assert.equal(r.rollbackVerified,false);
  assert.throws(()=>requireMatch({result:r}));
  assert.doesNotMatch(JSON.stringify(r),/\$M\$|\/Common\/|[0-9a-f]{64}/);
 }
 assert.equal(negative.maintenance.sslBinding,'REJECTED 01070313:3');
 assert.deepEqual(paired.maintenance.savedAndRunning,['VALIDATED_DISCARDED','VALIDATED_DISCARDED']);
});

test('temporary disk scope is fixed and read-only',()=>{
 const cmd=copyScript(123);
 assert.throws(()=>copyScript('123; false'));
 assert.match(cmd,/written@studio92trial124/);
 assert.doesNotMatch(cmd,/qm (set|stop|shutdown)|zfs (destroy|set|clone)/);
 if(process.platform==='linux')assert.equal(spawnSync('bash',['-n'],{input:cmd}).status,0);
 assert.ok(isInspection('trial12492'));
 const call=JSON.parse(request88('trial124-rc92').trim().split('\n').at(-1));
 assert.deepEqual(call.params,{name:'bigip_lab_trial124_rc92',arguments:{}});
 assert.match(metadataScript(true),/126976/);
 assert.doesNotMatch(metadataScript(),/126976/);
});
