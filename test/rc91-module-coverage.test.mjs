import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {audit,render,checkedReceipt,objectFamilies,profileContext} from '../scripts/rc91-module-coverage.mjs';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import forecast from './rc88-native-forecast.json' with {type:'json'};

test('rebuild the historical VE matrix with one row per provisioned profile and proposal',async()=>{
 const result=await audit();
 const {paired:p,earlier:h}=result;
 assert.equal(render(result),readFileSync('RC91-MODULE-COVERAGE.md','utf8').replaceAll('\r\n','\n'));
 assert.deepEqual(p.all,{total:1581,accepted:1114,mcpd:356,syntax:65,input:38,warning:8,unknown:0});
 assert.deepEqual(h.all,{total:1410,accepted:1066,mcpd:259,syntax:50,input:28,warning:6,unknown:1});
 assert.deepEqual(p.unpairedTotal,{total:273,accepted:193,mcpd:31,syntax:6,input:0,warning:0,unknown:43});
 assert.equal(p.unpaired.size,15);
 assert.equal(p.unpaired.get('DNS').unknown,15);
 assert.equal(p.unpaired.get('iRules LX').accepted,0);
 assert.equal(h.groups.get('asm,ilx,ltm').unknown,1);
 assert.equal(h.unique,1354);
 assert.equal(h.groups.size,18);
 assert.equal(p.groups.size,37);
 assert.equal(p.templates,2);
 assert.equal(p.strictReviews,1164);
 assert.equal(p.unknownForecasts+p.conflicts+p.mismatches,0);
 for(const [groups,total] of [[p.groups,p.all],[p.byPart,p.all],[p.unpaired,p.unpairedTotal],[h.groups,h.all]]){
  for(const key of Object.keys(total)){
   assert.equal([...groups.values()].reduce((n,r)=>n+r[key],0),total[key]);
  }
 }
});

test('the provisioned pair is separate from explicit objects, references and unknown families',()=>{
 assert.equal(objectFamilies('ltm virtual /Common/one {\n    profiles { /Common/clientssl { } }\n}\n'),'LTM');
 assert.equal(objectFamilies('ltm pool /Common/a { }\nltm pool /Common/b { }\nsecurity firewall policy /Common/fw { }\n'),'AFM + LTM');
 assert.equal(objectFamilies('sys provision sslo { level nominal }\n'),'SSLO provisioning');
 assert.throws(()=>objectFamilies('unknown family /Common/name { }\n'));
 assert.throws(()=>objectFamilies(''));
 assert.equal(profileContext('DNS + LTM'),'Neither');
 assert.equal(profileContext('APM + ASM + LTM'),'Neither');
 assert.equal(profileContext('APM + LTM'),'APM');
 assert.equal(profileContext('ASM + LTM + SSL'),'ASM');
 assert.equal(profileContext('LTM + iRules'),'Both');
 assert.equal(profileContext('HA group'),'n/a');
});

test('refuse substituted observations, reordered declarations and mismatched model forecasts',async()=>{
 await prepareFull();
 const rows=selectCases('rc88-full-asm-5'),plan=forecast.results[5];
 const raw=readFileSync('test/rc88-native-live-5.json','utf8').replaceAll('\r\n','\n');
 const record=checkedReceipt(5,raw,rows,plan);
 assert.equal(record.reports[0].length,194);
 for(const edit of [x=>x.reports[1].pop(),x=>x.reports[0][0][1]='INCONCLUSIVE',x=>x.profiles.reverse(),
  x=>x.version='other',x=>x.validationOnly=false,x=>x.unchanged=false,x=>x.deploymentEnabled=true]){
  const changed=structuredClone(record);
  edit(changed);
  assert.throws(()=>checkedReceipt(5,JSON.stringify(changed,null,2)+'\n',rows,plan));
 }
 assert.throws(()=>checkedReceipt(5,raw,rows.toReversed(),plan));
 assert.throws(()=>checkedReceipt(5,raw,rows,forecast.results[3]));
 const altered=structuredClone(plan);
 altered.rows[1][0][0]='INVALID';
 assert.throws(()=>checkedReceipt(5,raw,rows,altered));
});
