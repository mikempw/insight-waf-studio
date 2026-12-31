// Synthetic observations and recorded validation-only controls. No appliance,
// collector or credential access. A modeled round trip cannot approve a write.
import test from 'node:test';
import assert from 'node:assert/strict';
import {telemetryRow,telemetryQualify,telemetryUndo,telemetryReadback,telemetryRestored,telemetryPair} from '../lib/telemetry107.mjs';
import {settingsRow} from '../lib/settings-model106.mjs';
import {operations} from '../public/system-operations.mjs';
import {vectors} from './extended106-trial.mjs';
import discarded from '../evidence/extended-106-initial.json' with {type:'json'};
import exact from '../evidence/remedy-107-exact.json' with {type:'json'};
import prior from './rc91-ve-prior-transactions.json' with {type:'json'};

const [,command,undo]=vectors('initial').find(([id])=>id==='telemetry');
const row=telemetryRow(command);
const kind='analytics global-settings';
const disabled='offbox-protocol none offbox-tcp-addresses none offbox-tcp-port 0';
const enabled='offbox-protocol tcp offbox-tcp-addresses { 192.0.2.18 } offbox-tcp-port 514';
const levels='sys provision ltm { level nominal }\nsys provision asm { level nominal }\nsys provision afm { level none }\n';
const scoped=body=>levels+'# studio-recursive '+kind+' NONEMPTY\n'+kind+' {\n    '+body+'\n}\n';
const base=scoped(disabled),post=scoped(enabled);
const id=n=>n.toString(16).repeat(64);
function pair(){
 return ['asm','apm'].map((module,i)=>{
  const before={boot:id(i+3),running:id(i+5),saved:id(i+7),untouched:id(i+9),inventory:base.replace('asm',module)};
  const changed={...before,running:id(i+11),inventory:post.replace('asm',module)};
  return {target:id(i+1),version:'17.5.1.6',build:'0.0.25',ha:'Standalone',modules:module+',ltm',command,undo,
   before,changed,restored:{...before}};
 });
}

test('only the fixed telemetry control parses, and discarded controls do not establish stanza presence',()=>{
 const op=operations.find(o=>o.kind===kind);
 assert.equal(command,op.compile(op));
 assert.deepEqual(row,settingsRow(command));
 assert.equal(undo,op.inverse(row,kind+' { '+disabled+' }\n'));
 for(const invalid of [undefined,null,undo,command+' ',command+'\n'+command,command.replace('514','515'),
  command.replace('192.0.2.18','192.0.2.19'),command.replace('replace-all-with','add')])
  assert.equal(telemetryRow(invalid),null);
 for(const [i,{modules}] of pair().entries()){
  const initial=discarded.results[i],latest=exact.results[i],previous=prior.reports[i];
  assert.ok([initial,latest,previous].every(r=>r.modules===modules));
  assert.equal(initial.validationOnly,true);
  assert.equal(latest.validationOnly,true);
  assert.deepEqual(initial.checks.find(c=>c.id==='telemetry'),{id:'telemetry',forward:'CLEAN',combined:'CLEAN'});
  assert.deepEqual(latest.checks.filter(c=>c.id.startsWith('telemetry-')),[
   {id:'telemetry-form',merge:'ACCEPTED'},{id:'telemetry-defaults',merge:'ACCEPTED'}
  ]);
  assert.equal(previous.stanzas.analytics,'ABSENT');
  assert.equal(previous.effective.analytics,'MATCH');
 }
});

test('a present, explicitly disabled singleton round trips on each original standalone profile',()=>{
 const runs=pair(),original=structuredClone(runs);
 for(const {before,changed,restored} of runs){
  assert.deepEqual(telemetryQualify([row],before.inventory),[undo]);
  assert.equal(telemetryUndo(row,undo,before.inventory),true);
  assert.equal(telemetryReadback(row,changed.inventory,undo,before.inventory),true);
  assert.equal(telemetryRestored(row,restored.inventory,undo,before.inventory,changed.inventory),true);
 }
 assert.deepEqual(telemetryPair(runs),{stateMatched:true,deliveryVerified:false,rollbackVerified:false,
  productionApproved:false,deploymentEnabled:false});
 assert.deepEqual(runs,original);
});

test('default-only, mixed, stale or unbound settings cannot supply an inverse',()=>{
 for(const input of [undefined,null,'',levels,post,base+base,base+'\n',base.replace('NONEMPTY','EMPTY'),
  base.replace('NONEMPTY','ABSENT'),base.replace('asm','gtm'),base.replace('afm','ltm'),
  base.replace('level none','level nominal'),base.replace('level nominal','level minimum'),
  base.replace('port 0','port 514'),base.replace('addresses none','addresses { 192.0.2.18 }'),
  base.replace('protocol none','protocol tcp'),base.replace('port 0','port 0 offbox-tcp-port 0')]){
  assert.throws(()=>telemetryQualify([row],input));
  assert.equal(telemetryUndo(row,undo,input),false);
 }
 for(const rows of [null,[],[row,row],[{...row,key:'sys dns'}],[{...row,value:'192.0.2.19'}],[{...row,approved:true}]])
  assert.throws(()=>telemetryQualify(rows,base));
 assert.equal(telemetryUndo(row,undo),false);
 assert.throws(()=>telemetryReadback(row,post,undo));
 for(const wrong of [null,command,undo+' ',undo+'\n'+command,undo.replace('port 0','port 514')]){
  assert.equal(telemetryUndo(row,wrong,base),false);
  assert.throws(()=>telemetryReadback(row,post,wrong,base));
 }
});

test('readback binds the exact destination, all siblings, levels and original bytes',()=>{
 for(const wrong of [base,post.replace('192.0.2.18','192.0.2.19'),post.replace('514','515'),
  post.replace('192.0.2.18','192.0.2.18 192.0.2.19'),post.replace('514','514 description extra'),
  post.replace('asm','apm'),post.replace('afm','avr'),post.replace('NONEMPTY','EMPTY')])
  assert.throws(()=>telemetryReadback(row,wrong,undo,base));
 for(const wrong of [post,base.replace('NONEMPTY','EMPTY'),base.replace('afm','avr'),base+'\n'])
  assert.throws(()=>telemetryRestored(row,wrong,undo,base,post));
});

test('paired comparison rejects duplicate slots, reprovisioning, restarts, unrelated edits and incomplete recovery',()=>{
 for(const runs of [[],pair().slice(0,1),pair().reverse(),pair().concat(pair())])assert.throws(()=>telemetryPair(runs));
 for(const replace of [
  r=>r.target=id(1),r=>r.ha='Active',r=>r.build='0.0.26',r=>r.version='17.5.1.5',r=>r.modules='asm,ltm',
  r=>r.command=undo,r=>r.undo=command,r=>r.deploymentEnabled=true,r=>r.changed.running=r.before.running,
  r=>r.before.boot='missing',r=>r.changed.inventory=post,r=>r.restored.inventory=post,
  r=>{for(const state of [r.before,r.changed,r.restored])state.inventory=state.inventory.replace('apm','asm')}
 ]){
  const runs=pair();
  replace(runs[1]);
  assert.throws(()=>telemetryPair(runs));
 }
 for(const stage of ['changed','restored'])for(const field of ['untouched','boot','saved','running']){
  const runs=pair();
  runs[0][stage][field]=stage==='changed'&&field==='running'?'':id(15);
  assert.throws(()=>telemetryPair(runs));
 }
});
