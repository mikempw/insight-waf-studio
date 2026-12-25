import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import test from 'node:test';
import {readReceipt} from '../scripts/rc91-review-baseline.mjs';
import {selectCases,prepareFull} from './ve-corpus.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {dnatComparison} from '../public/rc91-service-comparison.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const profiles=['asm,ltm','apm,ltm'];

test('only the 109 frozen DNAT proposals have exact paired traffic alternatives in the original matrix',async()=>{
  await prepareFull();
  const entries=new Map();
  for(let part=0;part<=6;part++){
    const receipt=readReceipt(part);
    assert.deepEqual(receipt.profiles.map(p=>p.modules),profiles);
    const rows=selectCases('rc88-full-asm-'+part);
    assert.deepEqual(rows,selectCases('rc88-full-apm-'+part));
    assert.equal(hash(JSON.stringify(rows.map(r=>hash(r.text)))),receipt.inputs);
    for(const [index,{text}] of rows.entries())
      entries.set(text,{label:part+' #'+index,reports:receipt.reports.map(rows=>rows[index])});
  }
  assert.equal(entries.size,1353);
  const accepted=[[0,'ACCEPTED'],[0,'ACCEPTED']];
  for(const profile of profiles){
    const base=modeledBaseline(profile);
    const alternatives=new Set();
    let ports=0,both=0;
    for(const [text,source] of entries){
      const result=await dnatComparison(base,text,profile);
      const candidate=text.includes('translate-port disabled')&&text.includes(':8443 ')&&
        source.reports.every(([,status])=>status==='ACCEPTED');
      if(!candidate){
        assert.equal(result,null,source.label);
        continue;
      }
      assert.ok(result&&Object.isFrozen(result),source.label);
      assert.deepEqual(source.reports,accepted,source.label);
      const target=entries.get(result.text);
      assert.deepEqual(target?.reports,accepted,source.label);
      const {advice,text:alternative,...scope}=result;
      assert.deepEqual(scope,{sha256:hash(alternative),strict:'PASS',trafficReview:true,
        eligible:false,nativeVerified:false,deploymentEnabled:false,rollbackVerified:false});
      assert.match(advice,/\b443\b/);
      assert.match(advice,/\b8443\b/);
      assert.match(advice,/test the/);
      assert.equal(await dnatComparison(base,alternative,profile),null);
      const portOnly=text.replace('translate-port disabled','translate-port enabled');
      if(source.label==='3 #138'){
        assert.equal(target.label,'3 #137');
        assert.equal(entries.has(portOnly),false);
        assert.equal(alternative,portOnly.replace('translate-address disabled','translate-address enabled'));
        assert.match(advice,/both address and port translation/);
        assert.match(advice,/pool member address/);
        both++;
      }else{
        assert.equal(alternative,portOnly);
        assert.doesNotMatch(advice,/address and port/);
        ports++;
      }
      alternatives.add(alternative);
    }
    assert.deepEqual([ports,both,alternatives.size],[108,1,109]);
  }
});

test('an unrecorded edit, unsupported profile or changed baseline cannot borrow either recorded comparison',async()=>{
  await prepareFull();
  const base=modeledBaseline('asm,ltm');
  for(const [part,i] of [[3,138],[6,1]]){
    const original=selectCases('rc88-full-asm-'+part)[i].text;
    assert.ok(await dnatComparison(base,original,'asm,ltm'));
    for(const change of [original+'\n',original.replace('192.0.2.81','192.0.2.83'),
      original.replaceAll('qa_','local_'),original.replace(':8443 ',':443 '),
      original.replace('translate-port disabled','translate-port disabled translate-port disabled'),
      original.repeat(10),null,{}])
      assert.equal(await dnatComparison(base,change,'asm,ltm'),null);
    for(const [other,profile] of [[base+'\n','asm,ltm'],[base,'apm,ltm'],[base,'ltm'],['','asm,ltm']])
      assert.equal(await dnatComparison(other,original,profile),null);
  }
});
