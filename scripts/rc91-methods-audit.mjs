import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {editInspector} from './rc91-edit-replay.mjs';
import {comparePart,readObservation,predict,profiles} from './rc91-matrix.mjs';
import {selectCases} from '../test/ve-corpus.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import {structuralCandidate} from '../public/rc91-structural-inverse.mjs';
const pins={
 methods:'a2b729799b8355a6f83413ea1a6b781ac5f2cddfc60ae8b0528b611a0a838d33',
 methodguard:'08399d1c98b7f74083bd4f4622bd74a4a412a4dbe443b37f6042685d6e740373',
 methodmore:'6876b17b2ca8ead2bbfcc394b36905ff2b7e1f0e419ff037c0f6bc1390672f8e'
};
// These expectations concern synthetic requests. A VE merge result is
// never used to choose the expected pool or WAF enforcement decision.
const verbs={
 get:['GET'],several:['POST','PUT','PATCH'],custom:['QATEST'],sensitive:[],
 patch:['PATCH'],put:['PUT'],head:['HEAD'],options:['OPTIONS'],
 remove:['DELETE'],extension:['REPORT'],choices:['DELETE','OPTIONS']
};
const uncertain=['lower','proxy','response','empty','missing-values','wrong-field','bad-operator','no-http','wrong','unparsed'];
async function trace(inspect,base,text,part,id,stats,rejected=false){
 const more=part==='methodmore';
 const [group,...parts]=id.split('-');
 const key=parts.slice(part==='methodguard'?1:0).join('-');
 const tls=['https','secure'].includes(group),waf=['waf','secure'].includes(group);
 const prefix=more?'/Common/method91_other_':'/Common/method91_';
 const req={source:'192.0.2.35',protocol:'tcp',destination:more?'198.51.100.89':'198.51.100.99',
  port:more?(tls?8443:8081):(tls?443:80),hostname:more?'checkout.example.invalid':'shop.example.invalid',
  uri:more?'/orders/current':'/shop/cart'};
 const match=verbs[key]??['POST'];
 const probes=rejected?[{method:'POST'},{method:'GET'}]:[...new Set(['POST','GET','HEAD',...match,undefined])].map(method=>({method}));
 const host=['both','host','options','extension'].includes(key);
 const path=['both','path','options','remove'].includes(key);
 if(!rejected&&host)probes.push({method:match[0],hostname:'other.example.invalid'});
 if(!rejected&&path)probes.push({method:match[0],uri:'/other'});
 for(const probe of probes){
  const {method}=probe,label=[part,id,method,probe.hostname,probe.uri].join(' ');
  const tx=await inspect(base,text,undefined,JSON.stringify({...req,...probe}));
  const a=tx.flow.after;
  if(rejected){
   assert.equal(tx.status,'FAIL',label);
   assert.equal(tx.rollback_gate.verified,false,label);
   assert.equal(tx.flow.status,'NOT_RUN',label);
   assert.equal(a,null,label);
   stats.held++;
   continue;
  }
  assert.equal(tx.flow.request.method,method,label);
  stats.flows++;
  const unknown=uncertain.includes(key)||(!method&&key!=='first');
  // A complete configuration can have a verified inverse even when an
  // individual request leaves the WAF decision or method unresolved.
  const modeled=!unknown&&!waf;
  assert.equal(tx.status,modeled?'PASS':'REVIEW',label);
  assert.equal(tx.rollback_gate.verified,modeled,label);
  if(modeled)assert.equal(tx.flow.rollback.matches_modeled_path,true,label);
  if(key==='first'||key==='lower')assert.equal(tx.change_report.decision,'BLOCK',label);
  if(unknown||waf){
   assert.equal(a.outcome,'UNRESOLVED_POLICY',label);
   assert.equal(a.pool,null,label);
   assert.deepEqual(a.members,[],label);
  }
  if(waf){
   assert.equal(a.waf.enforcement_verified,false,label);
   assert.equal(a.waf.native_verified,false,label);
  }
  if(unknown){
   if(waf)assert.equal(a.waf.status,'UNRESOLVED',label);
   stats.unresolved++;
   continue;
  }
  const hit=key!=='first'&&!probe.hostname&&!probe.uri&&
   (key==='except'?!['GET','HEAD'].includes(method):match.includes(method));
  const pool=prefix+(hit?'shop':'main');
  if(waf){
   const disabled=!hit&&parts[0]==='disable';
   assert.equal(a.waf.candidate_pool,pool,label);
   assert.equal(a.waf.status,disabled?'DISABLED':'SELECTED',label);
   assert.equal(a.waf.policy,disabled?null:prefix+'guard',label);
   assert.equal(a.waf.rule,hit?'store':'otherwise',label);
   assert.equal(a.waf.client_ssl,tls,label);
   if(disabled)stats.disabled++;
   else stats.selected++;
  }else{
   assert.equal(a.outcome,'POOL',label);
   assert.equal(a.pool,pool,label);
   assert.equal(a.members.length,1,label);
   assert.equal(a.members[0].member,pool+'_node:'+(more?8181:8080),label);
   stats.routed++;
  }
 }
}
// For every extra refused service, prove that an alternative in the same
// paired trial keeps the target, both pools, method, TLS and WAF decisions.
function correctedHoldouts(rows,record){
 const repairs={
  wrong:['head','all invalid','all'],
  absent:['put','all equals','request all equals'],
  unparsed:['patch','/Common/tcp { }','/Common/tcp { } /Common/http { }']
 };
 let count=0;
 for(const {index,module,text} of rows){
  const [group,key]=module.split('/')[1].split('-');
  if(!repairs[key])continue;
  const [alternative,from,to]=repairs[key];
  const other=rows.find(r=>r.module==='methodmore/'+group+'-'+alternative);
  assert.ok(other,module);
  assert.equal(text.replace(from,to).replace('method91_other_absent','method91_other_shop'),other.text,module);
  for(const reports of record.reports){
   assert.notEqual(reports[index][1],'ACCEPTED');
   assert.equal(reports[other.index][1],'ACCEPTED');
   count++;
  }
 }
 return count;
}
export async function auditMethods(native=false){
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
   priorUnknown:original.unknown.length,verified:0,structural:0,omissions:0,premature:0,flows:0,unresolved:0,selected:0,disabled:0,routed:0,held:0};
  if(part==='methodmore'){
   const frozen=readFileSync('test/rc91-methodmore-candidate.json','utf8').replaceAll('\r\n','\n');
   assert.equal(createHash('sha256').update(frozen).digest('hex'),'fdac371407fe0eb3646b654ee100977100c32e472dc8e74dfa1755e7c0a33008');
   const candidate=JSON.parse(frozen);
   assert.deepEqual(candidate.profiles,profiles);
   const blind=comparePart(candidate.results[0],record);
   result.blindUnknown=blind.unknown.length;
   result.blindDisagreements=blind.disagreements.length;
   assert.deepEqual(blind.strictConflicts,[]);
   result.corrections=correctedHoldouts(selectCases('rc88-full-asm-'+part),record);
  }
  for(const [p,modules] of profiles.entries()){
   const base=modeledBaseline(modules);
   for(const {index,module,text} of selectCases('rc88-full-asm-'+part)){
    const tx=await inspect(base,text);
    const ref=await recordedMerge(base,text,modules,target,tx);
    assert.ok(ref.match&&!ref.eligible,module);
    const [,status]=record.reports[p][index];
    assert.equal(ref.record.native,status,module);
    assert.equal(ref.record.strict,tx.status,module);
    const risk=module.endsWith('-lower')?'POLICY_METHOD_CASE':
     module.endsWith('-first')?'POLICY_SHADOW':module.includes('-disable-')?'ASM_DISABLED':null;
    const verified=status==='ACCEPTED'&&(!risk||part==='methods'||modules==='asm,ltm');
    const missingAsm=verified&&modules==='apm,ltm'&&/^asm policy /m.test(text);
    if(missingAsm){
     assert.equal(ref.blocked,true,module);
     assert.equal(tx.change_report.decision,'BLOCK',module);
     assert.ok(tx.change_report.factors.some(f=>f.code==='ASM_PROVISIONING'&&f.points===80),module);
    }
    if(risk&&verified){
     assert.ok(ref.blocked,module);
     assert.equal(tx.change_report.decision,'BLOCK',module);
     assert.ok(tx.change_report.factors.some(f=>f.code===risk&&f.points===80),module);
    }
    assert.equal(tx.rollback_gate.verified,verified,module);
    if(!verified)assert.equal(ref.blocked,true,module);
    const undo=verified?tx.generated_rollback.script.trimEnd():await structuralCandidate({base,change:text,modules,tx});
    if(status!=='ACCEPTED'){
     assert.equal(tx.status,'FAIL',module);
     assert.equal(undo,null,module);
     await trace(inspect,base,text,part,module.split('/')[1],result,true);
     continue;
    }
    assert.equal(tx.status,verified?'PASS':'REVIEW',module);
    if(verified){
     assert.equal(tx.generated_rollback.matches_baseline,true,module);
     assert.equal(tx.generated_rollback.native_verified,false,module);
    }
    await trace(inspect,base,text,part,module.split('/')[1],result);
    assert.ok(undo,module);
    const lines=undo.split('\n');
    assert.deepEqual(lines.toSorted(),text.trimEnd().split('\n').map(line=>'delete '+line.split(' {')[0]).sort());
    const restored=await inspect(base,text,undo);
    assert.equal(restored.manual_rollback.matches_baseline,true,module);
    assert.equal(restored.rollback_gate.verified,verified,module);
    if(risk||missingAsm)assert.equal(restored.change_report.decision,'BLOCK',module);
    if(missingAsm)assert.ok(restored.change_report.factors.some(f=>f.code==='ASM_PROVISIONING'&&f.points===80),module);
    if(verified)result.verified++;
    else result.structural++;
    for(const [i,line] of lines.entries()){
     const remainder=lines.filter((_,j)=>i!==j);
     const partial=await inspect(base,text,remainder.join('\n'));
     assert.equal(partial.rollback_gate.verified,false,module);
     assert.notEqual(partial.manual_rollback.matches_baseline,true,module);
     result.omissions++;
     if(!line.startsWith('delete ltm virtual ')){
      const early=await inspect(base,text,[line,...remainder].join('\n'));
      assert.equal(early.rollback_gate.verified,false,module);
      assert.equal(early.manual_rollback.matches_baseline,false,module);
      result.premature++;
     }
    }
   }
  }
 }
 return results;
}
if(import.meta.main)console.log(await auditMethods(process.argv.includes('--native')));
