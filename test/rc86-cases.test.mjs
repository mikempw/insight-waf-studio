import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import data from '../public/qualification-data.mjs';
import {selectCases} from './ve-corpus.mjs';
import {validateRecord} from './rc30-coverage.mjs';
import operational from './rc31-operational.json' with {type:'json'};
import web from './ltm-web.json' with {type:'json'};
import asm from './rc30-asm-services.json' with {type:'json'};
import {cases86,count86,pin86} from './rc86-cases.mjs';

const sha=text=>createHash('sha256').update(text).digest('hex');
const digest='00432cb6da8f1456f3e511e081f7bba3337bea4991509a7ac43e7fee3a462d91';

test('ordered RC86 bytes match the archived appliance inputs and independently pinned digest',()=>{
 validateRecord(operational,'operational');
 validateRecord(web,'web');
 validateRecord(asm,'asm-services');
 const rows=cases86();
 assert.equal(count86,69);
 assert.equal(rows.length,69);
 assert.deepEqual(selectCases('rc86-asm'),rows);
 assert.equal(pin86,digest);
 assert.equal(sha(JSON.stringify(rows)),digest);
 assert.equal(new Set(rows.map(r=>r.sha256)).size,69);
 assert.equal(new Set(rows.map(r=>r.module)).size,69);
 const expected=[
  ...selectCases('operational'),
  ...selectCases('web').filter(r=>['web/binding/attached','web/binding/inactive','web/disabled-action'].includes(r.module)),
  ...selectCases('asm-services').filter(r=>/\/(http|https)\/(log|quiet)$/.test(r.module))
 ];
 assert.equal(expected.length,rows.length);
 for(const [index,input] of expected.entries()){
   const {module,text,sha256}=input;
   assert.deepEqual(rows[index],{module:index<37?module:'context86/'+module,index,text,sha256});
   assert.equal(sha(text),sha256);
   assert.doesNotMatch(text,/['\r\0]|@EPHEMERAL@|\b(?:gtm|password|secret|private-key)\b/i);
   for(const line of text.trimEnd().split('\n')){
     assert.match(line,/^(?:(?:ltm (?:monitor https|node|pool|virtual|policy|rule)|asm policy) \/Common\/qa_\w+ \{|    when HTTP_REQUEST \{ return \}$|\}$)/);
   }
 }
});

test('47 original holds and 22 distinct controls preserve correction links and provisioning boundaries',async()=>{
 const worker={TextEncoder,TextDecoder,atob,postMessage:r=>worker.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),worker);
 const holds=[],controls=new Set();
 for(const {module,index,text} of cases86()){
   const fresh=index>=37;
   const source=module.replace(/^context86\//,'');
   const matches=data.rows.filter(r=>r.sources.some(s=>s[2]===source)&&r.modules===(fresh?'asm,gtm,ltm':'asm,ltm'));
   assert.equal(matches.length,1,module);
   const [item]=matches;
   assert.equal(item.version,'17.5.1.6');
   assert.equal(item.build,'0.0.25');
   assert.equal(item.status,'ACCEPTED');
   if(item.correction){
     assert.equal(item.verdict,'REVIEW');
     assert.equal(item.rollback,0);
     holds.push(item);
   }else{
     assert.equal(item.verdict,'PASS');
     assert.equal(item.rollback,1);
     controls.add(item);
   }
   // Replay in the requested ASM/LTM context. This does not transfer any
   // native evidence from the GTM-provisioned archive to that context.
   await worker.onmessage({data:{mode:1,strict:true,target:item.version,network:'',
     base:'sys global-settings { hostname lab.example.invalid }\n',change:text}});
   const result=worker.result;
   assert.equal(result.native_verified,false);
   assert.equal(result.status,item.verdict,module);
   assert.equal(result.rollback_gate.verified,item.rollback===1,module);
   if(item.rollback)assert.equal(result.generated_rollback.matches_baseline,true,module);
 }
 assert.equal(holds.length,47);
 assert.equal(holds.filter(r=>r.modules==='asm,ltm').length,31);
 assert.equal(controls.size,22);
 assert.equal(new Set(holds.map(r=>r.correction.reference)).size,22);
 for(const item of holds){
   const target=[...controls].find(c=>c.sources[0][1]===item.correction.reference);
   assert.equal(target?.modules,item.modules);
 }
});

test('caller text, mutable results and changed source records are refused',()=>{
 assert.throws(()=>cases86('override'));
 const rows=cases86();
 assert.throws(()=>rows.reverse());
 assert.throws(()=>{rows[0].text+='unsafe';});
 for(const [object,key,altered] of [
   [web,'result','UNCONFIRMED'],[web,'provisioned',['asm,ltm']],
   [operational,'build','0.0.24'],[asm,'version','17.5.1.5'],[asm,'provisioned',['asm','ltm']],
   [web.rows[3],'status','INCONCLUSIVE'],[web.rows[42],'sha256',web.rows[0].sha256],
   [operational,'rows',operational.rows.toReversed()]
 ]){
   const original=object[key];
   try{object[key]=altered;assert.throws(()=>cases86());}
   finally{object[key]=original;}
 }
 assert.equal(sha(JSON.stringify(cases86())),digest);
});
