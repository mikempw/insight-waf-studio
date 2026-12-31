// All grants, reservations and browser records in this test are synthetic.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import test from 'node:test';
import {combinedWorkerScope,combinedGroups} from './combined107-exercise.mjs';
import {matchesUiReceipts,verifyUiReceipt} from './ui107-receipt.mjs';

const hash=value=>createHash('sha256').update(value).digest('hex');
const bytes=value=>Buffer.from(JSON.stringify(value));
const step='combined-qa-linux';
const waves=['ui-cache','ui-resolver','ui-app','ui-dos','ui-linked','ui-filter','ui-bot'];
function fixture(side='1',wave='ui-linked',start=100000){
 const key=step+side;
 const binding={inventory:hash('inventory'),journalDigest:hash('original journal'),
  pair:[[hash('target2'),hash('scope2')],[hash('target1'),hash('scope1')]]};
 const references=['asm,ltm','apm,ltm'].map((modules,i)=>({name:'F5BIGIP'+(i+1),target:hash('target'+(i+1)),modules,
  boot:hash('boot'+i),config:hash('config'+i),point:hash('snapshot'+i),running:hash('running'+i),saved:hash('saved'+i)}));
 const ref={...references[+side-1],disposableCopy:true,boot:hash('copy boot'+side),config:hash('copy config'+side),
  point:hash('copy snapshot'+side),modules:'apm,asm,ltm'};
 const spec={side,wave,platform:'linux',node:'/usr/bin/node',child:'/tmp/test/ui106-child.mjs',
  folder:'/tmp/test/operator',storage:'/tmp/test/state'};
 const grant={scope:'workflow94',schema:1,issued:start-1,expires:start+1200000,disposableCopies:false,
  code:hash('test code '+side),service:'qa_origin/priority/5-15-5',deploymentEnabled:false,binding,references,
  moduleTrial:ref,moduleWorker:spec,wizardFixture:combinedWorkerScope(side,step,ref,spec)};
 const batch={group:wave,index:0,digest:hash(combinedGroups[wave][0]),samples:Array(4).fill('AAAAAAAAAAAAAAAA'),
  history:['REVIEWED','DISPATCHING','RETAINED','RESTORING','RESTORED'],delivery:['RETAINED','RESTORED'],signOut:true};
 const result={version:'17.5.1.6',build:'0.0.25',modules:'apm,asm,ltm',platform:'linux',wave,
  batches:[batch],cleanup:true,productionApproved:false,status:'OBSERVED'};
 const stages=['setup','plain-AAAAAAAAAAAAAAAA','traced-AAAAAAAAAAAAAAAA',wave+'-0-deploy',wave+'-0-rollback','closing'];
 const files={
  [key+'-intent']:bytes({at:start,value:{step,side,fixture:grant.wizardFixture,wave}}),
  ...Object.fromEntries(stages.map((value,i)=>[key+'-stage-'+(i+1),bytes({at:start+30000*(i+1),value})])),
  [key+'-result']:bytes({at:start+210000,value:result})
 };
 return {key,side,grant,files,result};
}

const verify=({grant,side,files})=>verifyUiReceipt(bytes(grant),side,files);
const rejected=fn=>assert.throws(fn,{message:'UI_RECEIPT_UNCONFIRMED'});
function change(data,suffix,edit){
 const name=data.key+'-'+suffix;
 const record=JSON.parse(data.files[name]);
 edit(record);
 data.files[name]=bytes(record);
}
function report(subset=waves){
 const trials=[];
 for(const side of ['1','2'])for(const wave of subset){
  const data=fixture(side,wave,100000+trials.length*300000);
  trials.push({source:hash('source'+side).slice(0,40),...verify(data)});
 }
 return {version:'1.07',trials};
}

test('all seven UI plans verify both slots and export only the redacted protection-shaped result',()=>{
 for(const side of ['1','2'])for(const wave of waves){
  const data=fixture(side,wave);
  assert.deepEqual(verify(data),{slot:+side,disposableCopy:true,grant:hash(bytes(data.grant)),trial:data.grant.code,
   started:100000,finished:310000,managementRestored:true,baselineMatched:true,
   result:{...data.result,result:'OBSERVED'}});
 }
});

test('grant and frames require canonical bytes, correct filenames and exact writer order',()=>{
 const data=fixture();
 for(const raw of [data.grant,bytes({}),Buffer.from('{"token":"redaction-test"'),Buffer.alloc(65537),
  Buffer.from(JSON.stringify(data.grant)+'\n'),Buffer.from('{"scope":"other",'+JSON.stringify(data.grant).slice(1))])
  rejected(()=>verifyUiReceipt(raw,'1',data.files));
 for(const side of ['2',1,'3',null])rejected(()=>verify({...data,side}));
 for(const name of Object.keys(data.files)){
  const files={...data.files};
  delete files[name];
  rejected(()=>verify({...data,files}));
  const {at,value}=JSON.parse(data.files[name]);
  for(const raw of [{at,value},bytes({value,at}),bytes({at,value,extra:true}),
    Buffer.from(data.files[name]+'\n'),Buffer.alloc(16385)]){
   files[name]=raw;
   rejected(()=>verify({...data,files}));
  }
 }
 data.files[data.key+'-stage-7']=bytes({at:285000,value:'automatic-inverse-returned'});
 rejected(()=>verify(data));
});

test('the reservation binds both original targets, the disposable profile and exact UI worker',()=>{
 for(const edit of [
  g=>g.scope='ha94',g=>g.schema++,g=>g.cleanup=true,g=>g.platformTrial={},
  g=>g.service='other',g=>g.deploymentEnabled=true,g=>g.disposableCopies=true,
  g=>g.issued=100001,g=>g.expires=1150000,g=>g.expires=g.issued+2700001,g=>g.code='other',
  g=>g.binding.pair.pop(),g=>g.binding.pair[0][0]=hash('wrong target'),
  g=>g.binding.pair[0][1]=g.binding.pair[1][1],g=>delete g.binding.journalDigest,
  g=>g.references.reverse(),g=>g.references[1].modules='asm,ltm',
  g=>g.moduleTrial.disposableCopy=false,g=>g.moduleTrial.modules='asm,ltm',
  g=>g.moduleWorker.child='/tmp/test/qa106-child.mjs',g=>g.moduleWorker.storage='/tmp/elsewhere',
  g=>g.moduleWorker.platform='docker',g=>g.moduleWorker.side='2',g=>g.moduleWorker.wave='ui-app',
  g=>g.moduleWorker.wave='only-filter',g=>g.wizardFixture=hash('unrelated')
 ]){
  const data=fixture();
  edit(data.grant);
  rejected(()=>verify(data));
 }
 for(const field of ['target','config','boot','point']){
  const data=fixture(),g=data.grant;
  g.moduleTrial[field]=g.references[1][field];
  g.wizardFixture=combinedWorkerScope('1',step,g.moduleTrial,g.moduleWorker);
  change(data,'intent',r=>r.value.fixture=g.wizardFixture);
  rejected(()=>verify(data));
 }
});

test('intent, idle controls, deploy, rollback and closing must be complete and in order',()=>{
 for(const [suffix,edit] of [
  ['intent',r=>r.value.side='2'],['intent',r=>r.value.fixture=hash('other')],['intent',r=>r.value.wave='ui-app'],
  ['intent',r=>r.value.step='combined-qa-win32'],['stage-1',r=>r.at=100000],
  ['stage-2',r=>r.at=154999],['stage-3',r=>r.at=184999],['stage-4',r=>r.at=194999],
  ['stage-2',r=>r.value='traced-AAAAAAAAAAAAAAAA'],['stage-3',r=>r.value='traced-AAAAAAAAAAAAAAAB'],
  ['stage-4',r=>r.value='ui-linked-1-deploy'],['stage-5',r=>r.value='automatic-inverse-returned'],
  ['stage-6',r=>r.value='fixture-restore-ui-linked-0'],['result',r=>r.at=280000],['result',r=>r.at=1300000]
 ]){
  const data=fixture();
  change(data,suffix,edit);
  rejected(()=>verify(data));
 }
});

test('a worker receipt, a partial linked plan, failed cleanup or incomplete user session cannot pass',()=>{
 for(const edit of [
  (b,r)=>r.status='DISCARDED',(b,r)=>r.version='21.1',(b,r)=>r.build='0.0.26',
  (b,r)=>r.productionApproved=true,(b,r)=>r.cleanup=false,(b,r)=>r.platform='docker',
  (b,r)=>r.wave='ui-cache',(b,r)=>r.modules='asm,ltm',(b,r)=>r.result='OBSERVED',
  (b,r)=>r.batches.push(b),b=>b.group='only-filter',b=>b.index=1,
  b=>b.digest=hash(combinedGroups['ui-linked'][0].split('\n')[0]),
  b=>b.digest=hash(combinedGroups['ui-linked'][0].split('\n').reverse().join('\n')),
  b=>b.history.splice(3,1),b=>b.history.push('RESTORED'),b=>b.samples[3]='B'.repeat(16),
  b=>b.delivery.reverse(),b=>b.delivery.pop(),b=>b.signOut=false,b=>delete b.signOut,b=>b.replayRejected=true
 ]){
  const data=fixture();
  change(data,'result',r=>edit(r.value.batches[0],r.value));
  rejected(()=>verify(data));
 }
});

test('a public report allows paired subsets and mixed supervisor revisions, never extra claims or missing partners',()=>{
 for(let i=1;i<=waves.length;i++)assert.equal(matchesUiReceipts(report(waves.slice(0,i))),true);
 const valid=report(['ui-dos','ui-filter']);
 for(const edit of [
  r=>r.version='1.06',r=>r.deploymentEnabled=true,r=>r.trials=[],r=>r.trials.pop(),
  r=>r.trials.splice(0,2),r=>r.trials.reverse(),r=>r.trials[0].source='unknown',
  r=>r.trials[0].trial=r.trials[1].grant,r=>r.trials[1].grant=r.trials[0].grant,
  r=>r.trials[0].started=0,r=>r.trials[1].started=r.trials[0].finished,
  r=>r.trials[0].finished=r.trials[0].started+55000,r=>r.trials[3].finished+=2700000,
  r=>r.trials[0].slot=2,r=>r.trials[0].managementRestored=false,r=>r.trials[0].baselineMatched=false,
  r=>r.trials[0].disposableCopy=false,r=>r.trials[0].result.platform='docker',
  r=>r.trials[0].result.wave='only-filter',r=>r.trials[0].result.batches[0].signOut=false,
  r=>r.trials[0].result.batches[0].delivery.pop(),r=>r.trials[0].result.batches[0].history.pop(),
  r=>r.trials[0].result.replayRejected=true,r=>r.trials[0].result.productionApproved=true,
  r=>r.trials[0].result.trafficVerified=true,r=>r.trials[0].result=structuredClone(r.trials[1].result)
 ]){
  const altered=structuredClone(valid);
  edit(altered);
  assert.equal(matchesUiReceipts(altered),false,String(edit));
 }
 assert.equal(matchesUiReceipts(null),false);
 assert.equal(matchesUiReceipts(valid),true);
});
