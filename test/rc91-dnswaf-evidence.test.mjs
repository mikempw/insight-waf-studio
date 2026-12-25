import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {comparePart,predict,profiles,readObservation} from '../scripts/rc91-matrix.mjs';
import {dnswafCases} from './rc91-dnswaf-cases.mjs';
import {dnswafcustomCases} from './rc91-dnswafcustom-cases.mjs';
import {dnswafPair} from '../public/rc91-dnswaf-alternatives.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const parts=[
 ['dnswaf',dnswafCases(),'f99309c7ca675ae5111c53aee4f26cc53b691d91325cd35b4016747d7726af97',39],
 ['dnswafcustom',dnswafcustomCases(),'918019aefe5b8db7c85a0fae98c9d50789f1e121cf9dd35e7b12ecfa76d5806f',12]
];
for(const [part,cases,pin,accepted] of parts){
 test(part+' preserves blind forecasts, enforces paired agreement and never grants deployment',async()=>{
  const text=readFileSync('test/rc91-'+part+'-plan.json','utf8').replaceAll('\r\n','\n');
  assert.equal(hash(text),pin);
  const [blind]=JSON.parse(text).results;
  const receipt=await readObservation(part);
  assert.deepEqual(receipt.reports[0],receipt.reports[1]);
  const original=comparePart(blind,receipt);
  const primary=part==='dnswaf';
  assert.equal(original.unknown.length,primary?82:0);
  assert.deepEqual(original.disagreements,primary?[0,1].map(i=>[part,i,91,'ACCEPTED','R']):[]);
  const [current]=(await predict([part])).results;
  assert.deepEqual(comparePart(current,receipt),{
   counts:{ACCEPTED:accepted*2,MCPD_REJECTED:(cases.length-accepted)*2},
   unknown:[],disagreements:[],strictConflicts:[]
  });
  assert.equal(receipt.inputs,hash(JSON.stringify(cases.map(r=>hash(r.text)))));
  for(const [p] of profiles.entries()){
   for(const {index,text} of cases){
    const [,result,...codes]=receipt.reports[p][index];
    const ok=result==='ACCEPTED';
    assert.equal(current.rows[p].forecast[index],ok?'A':'R');
    assert.ok(ok?current.rows[p].strict[index]==='R':['F','R'].includes(current.rows[p].strict[index]));
    assert.equal(codes.length===0,ok);
    const pair=dnswafPair(text);
    assert.equal(dnswafPair(text+' '),null);
    if(!primary||ok){assert.equal(pair,null);continue}
    assert.ok(Object.isFrozen(pair)&&pair[2].trim());
    assert.equal(pair[0],text);
    const replacement=cases.find(c=>c.text===pair[1]);
    assert.equal(replacement.module,cases[index].module.split('-')[0]+'-standard');
    assert.equal(receipt.reports[p][replacement.index][1],'ACCEPTED');
    assert.equal(dnswafPair(pair[1]),null);
   }
  }
 });
}
