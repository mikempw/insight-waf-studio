import {createHash} from 'node:crypto';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {attachRecovery} from './rc46-evidence.mjs';
import {singletons} from './rc46-platform.mjs';
import observations from './rc46-recovery.json' with {type:'json'};
import data from '../public/qualification-data.mjs';

const inputs=new Map([['named','ltm node /Common/qa_node { address 192.0.2.10 }'],
 ['platform',singletons.keys().next().value],['alternative','ltm node /Common/qa_node { address 192.0.2.10 }']]);
function setup(){
 const make=modules=>({modules,status:'ACCEPTED',verdict:'REVIEW',rollback:0,guidance:[],
  build:'0.0.25',version:'17.5.1.6',checkpoint:{prefixes:1},sources:[['LTM','Lab example']]});
 return new Map([['named',make('asm,ltm')],['platform',make('asm,ltm')],['alternative',make('ltm')]]);
}
test('native observations do not transfer across provisioning contexts or authorize writes',()=>{
 const cases=setup();
 attachRecovery(cases,inputs,[['named','live',1],['platform','transaction',1]]);
 assert.equal(cases.get('alternative').nativeRecovery,undefined);
 assert.match(cases.get('alternative').guidance[0],/asm,ltm/);
 assert.equal(cases.get('platform').nativeRecovery.method,'transaction');
 for(const item of cases.values()){
  assert.equal(item.verdict,'REVIEW');
  assert.equal(item.rollback,0);
 }
});
test('incomplete, unknown, inconsistent and repeated evidence is rejected',()=>{
 for(const rows of [
  [['unknown','live',1]], [['platform','live',1]], [['named','transaction',1]],
  [['named','live',0]], [['named','live',2]], [['named','live',1],['named','live',1]]
 ])assert.throws(()=>attachRecovery(setup(),inputs,rows));
 for(const override of [{build:'other'},{status:'INCONCLUSIVE'},{verdict:'FAIL'},{rollback:1},{checkpoint:null}]){
  const cases=setup();
  Object.assign(cases.get('named'),override);
  assert.throws(()=>attachRecovery(cases,inputs,[['named','live',1]]));
 }
});
test('dashboard publishes each complete receipt once, independently of strict rollback',()=>{
 const rows=data.rows.filter(r=>r.nativeRecovery);
 assert.equal(rows.length,observations.length);
 const gained=rows.filter(r=>r.verdict==='PASS');
 assert.equal(gained.length,369);
 // Pin source membership as well as totals. An unrelated gain must never
 // compensate for losing a previously verified case.
 const digest=rows=>createHash('sha256').update(JSON.stringify(rows.map(r=>
  [r.version,r.build,r.modules,r.sources.map(s=>s[1])]))).digest('hex');
 assert.equal(digest(data.rows.filter(r=>r.rollback&&!r.nativeRecovery)),
  '4de981742dde3b811cb17bfbf0fb9c95a20de8450c91260f346ad6d7a3642881');
 const access=r=>['APM','APM + LTM'].includes(r.sources[0][0]);
 assert.equal(gained.filter(access).length,26);
 assert.equal(digest(gained.filter(access)),'b1c4509ba80855d05c476907efd24c7136ffffe8040affec554f9efcab8b818e');
 const newRefs=new Set([
  ...[0,1,2,4,5,8].map(i=>'rc29-provisioned #'+i),
  ...[2,15,16,17,18,26].map(i=>'ve-enabled #'+i),
  ...[11,13,18,19,49,54].map(i=>'ve-verdicts #'+i)
 ]);
 const standalone=r=>newRefs.has(r.sources[0][1]);
 const added=gained.filter(standalone);
 assert.equal(added.length,18);
 assert.equal(digest(added),'bf19929f5b33acb6026546ccbdbfa68311a5f7d140419d9e29ea541714d4be0b');
 assert.equal(digest(gained.filter(r=>!access(r)&&!standalone(r))),'a75e89f2e4057a028ccc8b8ee7d3a28351637d2b9c9a71b763c689a803ffdff7');
 assert.ok(gained.every(r=>r.nativeRecovery.method==='live'&&r.status==='ACCEPTED'&&r.rollback===1&&r.checkpoint.prefixes===r.nativeRecovery.objects));
 assert.equal(data.rows.filter(r=>r.rollback===1&&!r.nativeRecovery).length,624);
 assert.equal(data.rows.filter(r=>r.rollback===1).length,993);
});

test('a namespace hold links only to identical input on an exercised configuration',()=>{
 const cases=setup();
 attachRecovery(cases,inputs,[['alternative','live',1]],[['named','ltm node']]);
 assert.equal(cases.get('named').nativeRecovery,undefined);
 assert.equal(cases.get('named').recoveryControl.modules,'ltm');
 assert.throws(()=>attachRecovery(setup(),inputs,[],[['named','ltm pool']]));
 assert.throws(()=>attachRecovery(setup(),inputs,[['named','live',1]],[['named','ltm node']]));
});

test('every VE checkpoint hold has a scoped outcome without promotion',()=>{
 const holds=data.rows.filter(r=>r.status==='ACCEPTED'&&r.verdict==='REVIEW'&&r.checkpoint);
 assert.equal(holds.length,73);
 const methods={};
 for(const r of holds){
  assert.equal(r.rollback,0);
  assert.notEqual(Boolean(r.nativeRecovery),Boolean(r.hiddenNamespace));
  if(r.hiddenNamespace){
   assert.ok(r.recoveryControl?.reference,r.hiddenNamespace);
   assert.notEqual(r.recoveryControl.modules,r.modules);
  }
  const key=r.nativeRecovery?.method??'hidden';
  methods[key]=(methods[key]??0)+1;
 }
 assert.deepEqual(methods,{live:49,transaction:4,unchanged:2,'verify-only':1,hidden:17});
});
