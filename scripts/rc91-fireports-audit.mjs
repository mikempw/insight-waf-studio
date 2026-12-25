import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {editInspector} from './rc91-edit-replay.mjs';
import {comparePart,readObservation,predict,profiles} from './rc91-matrix.mjs';
import {selectCases} from '../test/ve-corpus.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import {structuralCandidate} from '../public/rc91-structural-inverse.mjs';
const pins={
 fireports:'51eafcdf2c095681fe99c0ba711317cde51bd9bb927d2520588d2405eb1b44e1',
 firefix:'a0ed8d2135d7560040ea13db2f920d9103b3e9668c134751617512418c9643b6'
};
// Independent expectations for synthetic packets. No traffic result is
// inferred from the VE's file verdict, even for an accepted declaration.
const windows={
 'range':[49999,50001],'range-source':[49999,50001],
 'source-miss':[50001,50001],'other-mode-miss':[50001,50001],
 'range-low':[50000,50100],'range-high':[49900,50000],'range-miss':[50001,50100],
 minimum:[1,1],maximum:[65535,65535],'all-ports':[1,65535]
};
function expectAction(key,n){
 if(['reverse','service','reverse-source','wildcard'].includes(key))return null;
 if(['first-drop','destination-miss'].includes(key))return 'drop';
 if(key==='no-source-port')return 'accept';
 if(n===undefined)return null;
 if(key==='multiple')return [49990,50000].includes(n)?'accept':'drop';
 const [low,high]=windows[key]??[50000,50000];
 return low<=n&&n<=high?'accept':'drop';
}
async function trace(inspect,base,text,id,stats){
 const group=id.split('-')[0],key=id.slice(group.length+1);
 const v6=group==='staged',udp=group==='udp',waf=group==='waf';
 const staged=v6!==key.startsWith('other-mode');
 const req={source:v6?'2001:db8:5::8':'192.0.2.8',destination:v6?'2001:db8:6::98':'198.51.100.98',
  port:udp?53:waf?443:80,protocol:udp?'udp':'tcp'};
 const [low,high]=windows[key]??[50000,50000];
 for(const source_port of new Set([undefined,50000,low,high,Math.max(1,low-1),Math.min(65535,high+1),...(key==='multiple'?[49990]:[])])){
  const tx=await inspect(base,text,undefined,JSON.stringify({...req,source_port}));
  const {after,review}=tx.flow,fw=after.firewall;
  const label=id+' client '+source_port;
  assert.ok(review&&!tx.rollback_gate.verified&&tx.status==='REVIEW',label);
  assert.equal(fw.native_verified,false,label);
  assert.equal(fw.traffic_verified,false,label);
  assert.equal(fw[staged?'enforced':'staged'],null,label);
  const rule=fw[staged?'staged':'enforced'],action=expectAction(key,source_port);
  assert.equal(rule.status,action?'MATCH':'UNRESOLVED',label);
  if(action){
   assert.equal(rule.action,action,label);
   assert.equal(rule.rule,action==='accept'?'clients':'otherwise',label);
   assert.equal(rule.rule_list,key==='linked'?'/Common/ports91_list':null,label);
  }
  const outcome=!staged&&action!=='accept'?(action?'AFM_DROP':'UNRESOLVED_FIREWALL'):waf?'UNRESOLVED_POLICY':'POOL';
  assert.equal(after.outcome,outcome,label);
  if(outcome==='UNRESOLVED_POLICY'){
   assert.equal(after.waf.status,'SELECTED',label);
   assert.equal(after.waf.enforcement_verified,false,label);
  }else assert.equal(after.waf,undefined,label);
  stats.flows++;
  if(!action)stats.unresolved++;
  if(outcome==='AFM_DROP')stats.drops++;
 }
}
export async function auditPorts(native=false){
 const {inspect,target}=editInspector(native,'merge');
 const current=await predict(Object.keys(pins),native);
 const results={};
 for(const plan of current.results){
  const {part}=plan;
  const raw=readFileSync('test/rc91-'+part+'-plan.json','utf8').replaceAll('\r\n','\n');
  assert.equal(createHash('sha256').update(raw).digest('hex'),pins[part]);
  const record=await readObservation(part);
  const original=comparePart(JSON.parse(raw).results[0],record);
  const score=comparePart(plan,record);
  assert.deepEqual(record.reports[0],record.reports[1]);
  assert.deepEqual([score.unknown,score.disagreements,score.strictConflicts],[[],[],[]]);
  const result=results[part]={counts:score.counts,priorDisagreements:original.disagreements.length,
   priorUnknown:original.unknown.length,structural:0,omissions:0,premature:0,flows:0,unresolved:0,drops:0};
  for(const [p,modules] of profiles.entries()){
   const base=modeledBaseline(modules);
   for(const {index,module,text} of selectCases('rc88-full-asm-'+part)){
    const tx=await inspect(base,text);
    const ref=await recordedMerge(base,text,modules,target,tx);
    assert.ok(ref.match&&ref.blocked&&!ref.eligible,module);
    const [,status]=record.reports[p][index];
    const key=module.split('/')[1].split('-').slice(1).join('-');
    const missing=key==='missing-list';
    const list=['list','source-list','list-range','list-block','ref-block','blocks','linked-list','late-list','broken-reference'].includes(key);
    const port=['zero','overflow','beyond','from-zero','negative'].includes(key);
    const wildcard=key==='wildcard';
    const refused=missing||list||port||wildcard;
    assert.equal(tx.status,refused?'FAIL':'REVIEW',module);
    assert.equal(tx.rollback_gate.verified,false,module);
    if(refused){
     assert.equal(status,missing?'MCPD_REJECTED':'SYNTAX_REJECTED',module);
     const code=missing?'AFM_PORT_LIST_REFERENCE':list?'AFM_PORT_LIST_FORMAT':
      wildcard?'AFM_PORT_WILDCARD':'AFM_PORT_NUMBER';
     assert.ok(tx.findings.some(f=>f.code===code&&f.level==='FAIL'),module);
    }else assert.equal(status,'ACCEPTED',module);
    assert.equal(ref.record.native,status,module);
    const undo=await structuralCandidate({base,change:text,modules,tx});
    if(status!=='ACCEPTED'){
     assert.equal(undo,null,module);
     continue;
    }
    await trace(inspect,base,text,module.split('/')[1],result);
    assert.ok(undo,module);
    const lines=undo.split('\n');
    assert.deepEqual(lines.toSorted(),text.trimEnd().split('\n').map(line=>'delete '+line.split(' {')[0]).sort());
    const restored=await inspect(base,text,undo);
    assert.equal(restored.manual_rollback.matches_baseline,true,module);
    assert.equal(restored.rollback_gate.verified,false,module);
    result.structural++;
    for(const [i,line] of lines.entries()){
     const remainder=lines.filter((_,j)=>i!==j);
     const partial=await inspect(base,text,remainder.join('\n'));
     assert.equal(partial.rollback_gate.verified,false,module);
     assert.notEqual(partial.manual_rollback.matches_baseline,true,module);
     result.omissions++;
     if(line.startsWith('delete security firewall ')){
      const early=await inspect(base,text,[line,...remainder].join('\n'));
      assert.equal(early.rollback_gate.verified,false,module);
      assert.equal(early.manual_rollback.matches_baseline,false,module);
      assert.ok(early.findings.some(f=>f.code==='AFM_DELETE_ORDER'),module);
      result.premature++;
     }
    }
   }
  }
 }
 return results;
}
if(import.meta.main)console.log(await auditPorts(process.argv.includes('--native')));
