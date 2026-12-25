import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {comparePart,predict,readObservation} from '../scripts/rc91-matrix.mjs';
import {vsixCases} from './rc91-vsix-cases.mjs';
import {vsixcustomCases} from './rc91-vsixcustom-cases.mjs';
import {gatewayAudit} from '../scripts/rc91-gateway-audit.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const groups=[
 ['vsix',vsixCases(),'4f974cc6b6846200f5c2990c00ddb74adde11988afb0a454f4f791360552c99d'],
 ['vsixcustom',vsixcustomCases(),'82c476b08e784ee00d7d129253bfd21c3f2d7ed624d5249955d0fd737a9f6218']
];
for(const [part,cases,pin] of groups){
 test(part+' checks both VE outcomes against the frozen plan and the current workers',async()=>{
  const raw=readFileSync('test/rc91-'+part+'-plan.json','utf8').replaceAll('\r\n','\n');
  assert.equal(hash(raw),pin);
  const [blind]=JSON.parse(raw).results;
  const receipt=await readObservation(part);
  assert.equal(receipt.inputs,hash(JSON.stringify(cases.map(r=>hash(r.text)))));
  assert.equal(receipt.rollbackVerified,false);
  assert.equal(receipt.serviceRecoveryVerified,false);
  assert.deepEqual(receipt.reports[0],receipt.reports[1]);
  const original=comparePart(blind,receipt),primary=part==='vsix';
  assert.equal(original.unknown.length,primary?140:0);
  assert.deepEqual([original.disagreements,original.strictConflicts],[[],[]]);
  const [current]=(await predict([part])).results;
  const result=comparePart(current,receipt);
  assert.deepEqual(result.counts,primary?{ACCEPTED:84,MCPD_REJECTED:104,SYNTAX_REJECTED:4}:
   {ACCEPTED:52,MCPD_REJECTED:52});
  assert.deepEqual([result.unknown,result.disagreements,result.strictConflicts],[[],[],[]]);
  for(const [p,report] of receipt.reports.entries()){
   for(const {index,module} of cases){
    const accepted=report[index][1]==='ACCEPTED';
    assert.equal(current.rows[p].forecast[index],accepted?'A':'R',module);
    const strict=current.rows[p].strict[index];
    if(!accepted){
     assert.notEqual(strict,'P',module);
     // Confirm a same-family, same-service comparison for every negative
     // control, including the renamed cases outside the example picker.
     const standard=cases.find(c=>c.module===module.split('-').slice(0,primary?1:2).join('-')+'-standard');
     assert.equal(report[standard.index][1],'ACCEPTED');
     assert.equal(current.rows[p].strict[standard.index],'P');
    }else assert.equal(strict,module.endsWith('-subnet')?'R':'P',module);
   }
  }
 });
}

test('reject incomplete IPv6 inverses and require the gateway route to be removed first',async()=>{
 const r=await gatewayAudit(false,true);
 assert.deepEqual([r.verified,r.structural,r.rejected],[128,8,160]);
 assert.deepEqual([r.omissions,r.early,r.gatewayOrder],[1244,808,156]);
 assert.equal(r.trafficVerified,false);
 assert.equal(r.committedRecovery,false);
});
