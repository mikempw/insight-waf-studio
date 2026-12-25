import assert from 'node:assert/strict';
import controls from './rc31-operational.json' with {type:'json'};
import {validateRecord} from './rc30-coverage.mjs';
import {selectCases} from './ve-corpus.mjs';

// The only edits compared here are single-field alternatives from the RC31
// capture. Never substitute the alternative's result for the original verdict.
function alternative(text){
 const timing=text.match(/interval 0 timeout 16|interval 5 timeout 0/);
 if(timing)return {
  code:'MONITOR_ZERO',
  text:text.replace(timing[0],'interval 5 timeout 16'),
  reason:'Use interval 5 and timeout 16 for this HTTPS monitor. Confirm health transitions and failure detection time.'
 };
 const minimum=text.match(/min-active-members (\d+)/);
 if(minimum&&Number(minimum[1])>2)return {
  code:'POOL_PRIORITY_CAPACITY',
  text:text.replace(minimum[0],'min-active-members 2'),
  reason:'Reduce min-active-members from '+minimum[1]+' to 2 to match the two configured members. Test priority behavior when one member fails.'
 };
 const mask=text.match(/(rate-limit-(src|dst)-mask) (\d+)/);
 if(mask&&Number(mask[3])>32)return {
  code:'RATE_MASK_SCOPE',
  text:text.replace(mask[0],mask[1]+' 32'),
  reason:'Set '+mask[1]+' to 32 for this IPv4 listener. Confirm the intended '+(mask[2]==='src'?'source':'destination')+' grouping under traffic.'
 };
}

// Only complete, archived declarations count as exceptions to the original
// strict REVIEW. A similar setting on another service is not evidence.
const risks=new Map(selectCases('operational').map(({text})=>[text,alternative(text)?.code]));
export const operationalRisk=text=>risks.get(text)??null;

export function operationalCorrections(cases,inputs){
 validateRecord(controls,'operational');
 const {version,build,provisioned}=controls;
 const modules=provisioned.join(',');
 const byText=new Map();
 for(const [ordinal,fixture] of selectCases('operational').entries()){
  const row=controls.rows[ordinal];
  assert.equal(row.status,'ACCEPTED');
  assert.equal(row.sha256,fixture.sha256);
  const id=[version,build,modules,row.sha256].join('/');
  const item=cases.get(id);
  assert.ok(item&&inputs.get(id)===fixture.text,'Missing exact operational input '+id);
  assert.deepEqual([item.version,item.build,item.modules,item.status],[version,build,modules,'ACCEPTED']);
  assert.ok(!byText.has(fixture.text));
  byText.set(fixture.text,item);
 }
 const links=[];
 for(const [text,item] of byText){
  const edit=alternative(text);
  if(!edit){
   assert.equal(item.verdict,'PASS');
   assert.equal(item.rollback,1);
   continue;
  }
  assert.equal(item.verdict,'REVIEW');
  assert.equal(item.rollback,0);
  assert.ok(item.findings.includes(edit.code));
  const target=byText.get(edit.text);
  assert.equal(target?.verdict,'PASS');
  assert.equal(target.rollback,1);
  const reference=target.sources[0][1];
  assert.ok(typeof reference==='string'&&reference.trim());
  links.push({item,reference,reason:edit.reason});
 }
 assert.equal(links.length,29);
 // Publish only after all originals and alternatives have been checked.
 for(const {item,reference,reason} of links){
  item.correction={reference,reason};
  const hint='Recorded alternative '+reference+' passed VE merge validation and offline rollback. '+reason;
  if(!item.guidance.includes(hint))item.guidance.push(hint);
 }
 return links.length;
}
