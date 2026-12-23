import test from 'node:test';
import assert from 'node:assert/strict';
import {appendReview} from '../public/rc88-review.mjs';
import snapshot from '../public/qualification-data.mjs';

const {rows}=snapshot;
const holds=rows.filter(r=>['visibility','credentials'].includes(r.reviewAction));
const ldap=holds.filter(r=>r.validation87.template);
function element(tag){
 return {tag,children:[],textContent:'',selectedIndex:0,ownerDocument:{createElement:element},
  append(...nodes){this.children.push(...nodes);},
  setAttribute(key,value){this[key]=value;},
  all(){return [this,...this.children.flatMap(c=>c.all())];},
  text(){return this.all().map(n=>n.textContent).join(' ');}};
}
function render(row,records=rows){
 const root=element('div');
 appendReview(root,row,records);
 return root.children[0];
}

test('only the 17 unavailable namespaces and two separate LDAP holds receive a recovery guide',()=>{
 const guides=rows.filter(r=>render(r));
 assert.deepEqual(guides,holds);
 assert.equal(holds.length,19);
 assert.equal(ldap.length,3);
 assert.equal(ldap.filter(r=>r.hiddenNamespace).length,1);
 for(const r of holds){
  const view=render(r);
  assert.equal(view.tag,'details');
  assert.match(view.text(),/Review required/);
  assert.equal(view.text().includes('For comparison only'),!!r.hiddenNamespace);
  if(r.hiddenNamespace)assert.ok(view.text().includes(r.recoveryControl.modules.toUpperCase().replaceAll(',',' + ')));
  assert.ok(view.text().includes(r.hiddenNamespace??'apm aaa ldap'));
 }
});

test('readback, existing object, new object and drift choices remain advisory and local',()=>{
 for(const r of holds){
  const before=structuredClone(r);
  const guide=render(r);
  const select=guide.all().find(n=>n.tag==='select');
  const status=guide.all().find(n=>n.role==='status');
  const checks=guide.all().find(n=>n.tag==='ol');
  assert.equal(select.children.length,4);
  assert.match(status.text(),/cannot prove absence/);
  assert.equal(checks.hidden,true);
  for(const [index,reason,hidden] of [
   [2,/Do not delete an existing object/,false],
   [1,/remove only new objects/,false],
   [3,/Discard the stale plan/,true],
   [0,/cannot prove absence/,true],
   [-1,/cannot prove absence/,true]
  ]){
   select.selectedIndex=index;
   select.onchange();
   assert.match(status.text(),reason);
   assert.equal(checks.hidden,hidden);
   assert.deepEqual(r,before);
  }
  assert.match(checks.text(),/each partial result/);
  assert.match(checks.text(),/compare the restored objects/);
  assert.equal(render(r).all().find(n=>n.tag==='ol').hidden,true);
 }
});

test('all three LDAP templates require both bind outcomes and credential cleanup, with no credential entry',()=>{
 for(const r of ldap){
  const view=render({...r,guidance:['sensitive marker'],remedies:[{reason:'sensitive marker'}]});
  assert.match(view.text(),/allowed bind and a denied bind/);
  assert.match(view.text(),/revoke the disposable secret/);
  assert.match(view.text(),/cannot prove authentication/);
  assert.doesNotMatch(view.text(),/sensitive marker|@EPHEMERAL@|delete apm/i);
  assert.ok(view.all().every(el=>['details','summary','p','label','select','option','ul','ol','li'].includes(el.tag)));
 }
});

test('stale builds and contradictory original evidence do not prompt a recovery guide',()=>{
 for(const r of holds){
  for(const patch of [{version:'21.1'},{build:'0.0.26'},{status:'MCPD_REJECTED'},{rollback:1},
    {verdict:'PASS'},{validation87:null},{validation87:{template:!r.validation87.template}},
    {hiddenNamespace:'unknown'}]){
   assert.equal(render({...r,...patch}),undefined);
  }
 }
});

test('missing, ambiguous or incompatible control evidence suppresses the comparison',()=>{
 for(const r of holds.filter(r=>r.hiddenNamespace)){
  const control=r.recoveryControl;
  const omit=records=>assert.doesNotMatch(render(r,records).text(),/For comparison only/);
  if(!r.validation87.template){
   assert.doesNotMatch(render({...r,recoveryControl:{...control,undo:'delete ltm node /Common/unrelated'}}).text(),/For comparison only/);
  }
  if(control.externalObjects){
   assert.doesNotMatch(render({...r,recoveryControl:{...control,externalObjects:0}}).text(),/For comparison only/);
   continue;
  }
  const t=rows.find(x=>x.sources.some(s=>s[1]===control.reference));
  omit([]);
  omit([t,t]);
  for(const patch of [{version:'17.5.1.5'},{build:'0.0.26'},{modules:r.modules},
   {nativeRecovery:null},{nativeRecovery:{method:'transaction',objects:t.nativeRecovery.objects}},
   {nativeRecovery:{method:'live',objects:0}},{status:'INCONCLUSIVE'},{rollback:1-t.rollback}]){
   omit([{...t,...patch}]);
  }
 }
});

test('each sandbox listing has its own outcome and leaves every original review open',()=>{
 const messages={
  READABLE:'Listing succeeded',
  HIDDEN:'Object family unavailable for listing',
  UNKNOWN:'No conclusive listing result'
 };
 for(const r of holds){
  const family=r.hiddenNamespace??'apm aaa ldap';
  for(const asm of Object.keys(messages))for(const apm of Object.keys(messages)){
   const row={...r,readback88:{family,asm,apm}};
   const before=structuredClone(row);
   const guide=render(row);
   const list=guide.all().find(el=>el.tag==='ul');
   assert.deepEqual(list.children.map(el=>el.textContent),[
    'ASM + LTM · '+messages[asm],
    'APM + LTM · '+messages[apm]
   ]);
   assert.ok(guide.text().includes('RC.88 lab readback for '+family));
   assert.match(guide.text(),/do not establish object presence or absence, validate credentials, verify rollback or approve deployment/);
   assert.match(guide.text(),/original review stays open/);
   assert.equal(guide.all().find(el=>el.tag==='select').selectedIndex,0);
   assert.equal(guide.all().find(el=>el.tag==='ol').hidden,true);
   assert.deepEqual(row,before);
  }
 }
});

test('missing, cross-family or invalid readback never implies a successful listing',()=>{
 for(const r of holds){
  const family=r.hiddenNamespace??'apm aaa ldap';
  for(const readback88 of [null,undefined,{family,asm:'READABLE'},
   {family:family==='gtm link'?'apm aaa ldap':'gtm link',asm:'READABLE',apm:'READABLE'},
   {family,asm:'READABLE',apm:'sensitive marker'},{family,asm:'toString',apm:'HIDDEN'}]){
   const text=render({...r,readback88}).text();
   assert.doesNotMatch(text,/RC\.88 lab readback|Listing succeeded|sensitive marker/);
   assert.match(text,/Review required/);
  }
 }
});
