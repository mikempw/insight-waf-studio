import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {comparePart,predict,profiles,readObservation} from '../scripts/rc91-matrix.mjs';
import {iroutesCases} from './rc91-iroutes-cases.mjs';
import {iroutecustomCases} from './rc91-iroutecustom-cases.mjs';
import {iroutesPair} from '../public/rc91-iroutes-alternatives.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const parts=[
 ['iroutes',iroutesCases(),'8b9bbe2634283ec05a844b91def1c64ffe40f49ee592d5c51910fd9bd30274c6',40],
 ['iroutecustom',iroutecustomCases(),'ff66394027b5dc71033852e8dacb0ee08a6ad147bb30a4c0204a5442349284d3',13]
];
for(const [part,cases,pin,accepted] of parts){
 test(part+' preserves blind forecasts, enforces paired agreement and never grants deployment',async()=>{
  const text=readFileSync('test/rc91-'+part+'-plan.json','utf8').replaceAll('\r\n','\n');
  assert.equal(hash(text),pin);
  const [blind]=JSON.parse(text).results;
  const receipt=await readObservation(part);
  const [a,b]=receipt.reports;
  assert.deepEqual(a.map(row=>row.slice(0,2)),b.map(row=>row.slice(0,2)));
  if(part==='iroutes'){
   assert.deepEqual(a.flatMap((row,i)=>row.join()===b[i].join()?[]:[i]),[87]);
   assert.equal(cases[87].module,'iroutes/host-missing-default');
   assert.deepEqual([a[87][2],b[87][2]],['01020056','01020036']);
  }
  const original=comparePart(blind,receipt);
  const primary=part==='iroutes';
  assert.equal(original.unknown.length,primary?72:0);
  assert.deepEqual(original.disagreements,primary?[0,1].flatMap(i=>[12,36,60,84].map(j=>[part,i,j,'ACCEPTED','R'])):[]);
  const [current]=(await predict([part])).results;
  assert.deepEqual(comparePart(current,receipt),{
   counts:{ACCEPTED:accepted*2,MCPD_REJECTED:(cases.length-accepted)*2},
   unknown:[],disagreements:[],strictConflicts:[]
  });
  assert.equal(receipt.inputs,hash(JSON.stringify(cases.map(r=>hash(r.text)))));
  for(const [p] of profiles.entries()){
   assert.equal([...current.rows[p].strict].filter(c=>c==='P').length,primary?40:13);
   for(const {index,text} of cases){
    const [,result,...codes]=receipt.reports[p][index];
    const ok=result==='ACCEPTED';
    assert.equal(current.rows[p].forecast[index],ok?'A':'R');
    const modeled=/-(standard|https|explicit-http|same-pool|client-(tls-)?no-http|no-default|detached(-tcp)?|client-(udp|fast)|fast-http|duplicate)$/.test('-'+cases[index].module.split('/')[1]);
    assert.equal(current.rows[p].strict[index],modeled?'P':ok?'R':'F',cases[index].module);
    assert.equal(codes.length===0,ok);
    const pair=iroutesPair(text);
    assert.equal(iroutesPair(text+' '),null);
    if(!primary||ok){assert.equal(pair,null);continue}
    assert.ok(Object.isFrozen(pair)&&pair[2].trim());
    assert.equal(pair[0],text);
    const replacement=cases.find(c=>c.text===pair[1]);
    const name=cases[index].module,group=name.split('-')[0];
    const fixed=name.endsWith('-detached-pool')?'detached':/-(bad-tls|tls-no-http)$/.test(name)?'https':'standard';
    assert.equal(replacement.module,group+'-'+fixed);
    assert.equal(receipt.reports[p][replacement.index][1],'ACCEPTED');
    assert.equal(iroutesPair(pair[1]),null);
   }
  }
 });
}
