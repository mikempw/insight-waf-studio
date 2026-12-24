import test from 'node:test';
import assert from 'node:assert/strict';
import {appendReview,rehearseLdap} from '../public/rc88-review.mjs';
import snapshot from '../public/qualification-data.mjs';

const templates=snapshot.rows.filter(row=>row.validation87?.template);
function held(result){
 assert.equal(result.synthetic,true);
 assert.equal(result.verdict,'REVIEW');
 assert.equal(result.deviceContacted,false);
 assert.equal(result.rollbackVerified,false);
 assert.equal(result.deploymentEnabled,false);
}

test('three LDAP templates rehearse both starting states without promoting historical evidence',()=>{
 assert.deepEqual(templates.map(row=>row.modules).sort(),['apm,asm,ltm','apm,ltm','asm,ltm']);
 for(const row of templates){
  const before=structuredClone(row);
  for(const state of ['existing','absent']){
   const result=rehearseLdap(row,state);
   held(result);
   assert.equal(result.outcome,'MATCH');
   assert.equal(result.checks.length,6);
   assert.ok(result.checks.every(c=>c.matched&&c.actual===c.expected));
   assert.deepEqual(result.checks.map(c=>c.expected),
    ['allowed','denied',state==='existing'?'original binding':'absent','revoked','denied','allowed']);
   assert.equal(result.checks[5].step,state==='existing'?'Original bind after undo':'Independent directory check');
  }
  assert.deepEqual(row,before);
 }
});

test('bind failures, timeouts, missing results, ineffective revocation and incomplete undo remain blocked',()=>{
 for(const row of templates)for(const state of ['absent','existing']){
  for(const [fault,i,actual] of [
   ['allowedDenied',0,'denied'],['deniedAllowed',1,'allowed'],['timeout',1,'timeout'],
   ['restoreFailed',2,'temporary'],['revocationFailed',3,'active'],['stillValid',4,'allowed'],
   ['incomplete',4,'missing'],['directoryDown',4,'unreachable'],['restoredBindFailed',5,'denied']
  ]){
   const result=rehearseLdap(row,state,fault);
   held(result);
   if(state==='absent'&&fault==='restoredBindFailed'){
    assert.equal(result.outcome,'BLOCKED');
    continue;
   }
   assert.equal(result.outcome,'MISMATCH');
   assert.equal(result.checks.length,6);
   assert.equal(result.checks[i].matched,false);
   assert.equal(result.checks[i].actual,actual);
   if(i<2)assert.ok(result.checks.slice(2).every(c=>c.matched));
   if(fault==='stillValid')assert.equal(result.checks[3].matched,true);
   if(fault==='directoryDown')assert.equal(result.checks[5].matched,false);
  }
 }
});

test('unrecognized baselines, profiles, source substitutions and arbitrary fault text cannot enter results',()=>{
 const row=templates[0];
 for(const args of [[null,'existing'],[row,'missing'],[row,'drift'],[row,'absent','private marker'],
  [row,'existing',{secret:'private marker'}],...[{version:'21.1'},{build:'0.0.26'},{modules:'ltm'},
    {reviewAction:'visibility'},{sources:[]},{sources:templates[1].sources},{status:'REJECTED'},
    {verdict:'PASS'},{rollback:1},{validation87:templates[1].validation87},{hiddenNamespace:'other'}]
    .map(patch=>[{...row,...patch},'existing'])]){
  const result=rehearseLdap(...args);
  held(result);
  assert.equal(result.outcome,'BLOCKED');
  assert.deepEqual(result.checks,[]);
  assert.doesNotMatch(JSON.stringify(result),/private marker/);
 }
});

function element(tag){
 const children=[];
 let value='';
 return {tag,children,ownerDocument:{createElement:element},setAttribute(){},
  set textContent(text){value=text;children.length=0},
  get textContent(){return value+children.filter(c=>!c.hidden).map(c=>c.textContent).join(' ')},
  append(...nodes){children.push(...nodes)},
  all(){return [this,...children.flatMap(c=>c.all())]}};
}

test('the existing state picker shows synthetic examples only for known states without credential controls',()=>{
 for(const row of templates){
  const root=element('div');
  appendReview(root,row,snapshot.rows);
  const select=root.all().find(x=>x.tag==='select');
  for(const index of [0,1,2,3,2,0,-1]){
   select.selectedIndex=index;
   select.onchange();
   if(index===1||index===2){
    assert.match(root.textContent,/Synthetic LDAP rehearsal. Review remains open/);
    assert.match(root.textContent,/No directory or BIG-IP was contacted/);
    assert.match(root.textContent,/Fresh bind after revocation expected denied, observed allowed/);
    assert.match(root.textContent,index===1?/expected absent, observed absent/:/expected original binding, observed original binding/);
    assert.equal(root.textContent.match(/Allowed bind ·/g).length,1);
   }else assert.doesNotMatch(root.textContent,/Synthetic LDAP rehearsal|Failure example/);
   assert.ok(!root.all().some(el=>['input','textarea','button','a'].includes(el.tag)));
  }
 }
});
