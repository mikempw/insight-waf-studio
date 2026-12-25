import {start,readReceipt,refusalCodes,checkAccepted} from './rc91-review-baseline.mjs';
// Publish only validated, complete, paired observations. Never infer an
// appliance result for an edited fixture or a different inventory.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {parts,profiles,readObservation,comparePart,predict} from './rc91-matrix.mjs';
import {selectCases} from '../test/ve-corpus.mjs';
import {workerBytes} from '../test/rc88-cross-trial.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import previous from '../public/rc88-full-data.mjs';
const hash=data=>createHash('sha256').update(data).digest('hex');
export const receiptSum=()=>hash(parts.map(part=>readFileSync('test/rc91-ve-matrix-'+part+'.json','utf8').replaceAll('\r\n','\n')).join(''));
export const reviewed='973cafd8e3f14584b5a8bbaad59826ad3f0cc957625e67da0e1aaa4a4ceebe22';

const pairedErrors={
 UNRESOLVED:['01020036','01020056','01070341','01070277','01070335','01070022','0107163f'],
 LINK_DATACENTER_REFERENCE:['01070178'],DNS_PARENT:['01020036'],ASM_ACTION_REFERENCE:['01020036'],
 ASM_BINDING_REFERENCE:['01020036'],ASM_LOG_REFERENCE:['01020036'],AFM_RULE_LIST_REFERENCE:['01020036'],
 AFM_POLICY_REFERENCE:['01070712'],WEIGHTED_MEMBER_LIMIT:['0107007a'],WEIGHTED_NODE_LIMIT:['0107007b'],
 COOKIE_HTTP:['01070309'],ASM_HTTP_REQUIRED:['010716d9','01070309'],ASM_WEBSECURITY:['010716d9','01070309'],
 IRULE_HTTP_PROFILE:['01070309'],ASM_CONTROL_REQUIRED:['010716f2'],POLICY_EMPTY:['0107172b'],
 NODE_MEMBER_MONITOR:['01070588'],ACCESS_POLICY_REFERENCE:['01020036','01071c08'],
 ACCESS_LOG_REFERENCE:['01070734'],ACCESS_HTTP_REQUIRED:['01070734','01070309'],
 AFM_SOURCE_LIST:['01020036'],DEVICE_GROUP_MEMBER:['01020036'],
 WIDEIP_POOL_REFERENCE:['01070233'],AVR_OFFBOX_TARGET:['01071af9'],URL_CATEGORY_DISPLAY_NAME:['01070734']
};
const receipts=new Map();
function confirmedDependency(part,index,code,tx){
 const previous=start.results.find(row=>row.part===part);
 if(!previous?.rows.every(row=>row.strict[index]==='R'&&row.forecast[index]==='R'))return false;
 const finding=tx.findings.find(f=>f.level==='FAIL'&&f.scope?.startsWith('Modeled empty lab inventory only.'));
 if(!finding||!pairedErrors[finding.code]?.includes(code))return false;
 if(!receipts.has(part))receipts.set(part,readReceipt(part));
 const r=receipts.get(part);
 return r.reports.some(rows=>rows[index][2]===code)&&r.reports.every(rows=>{
  const [exit,status,id]=rows[index];
  return exit===1&&status==='MCPD_REJECTED'&&pairedErrors[finding.code].includes(id);
 });
}

// Receipts pin the original worker. Only the reviewed changes below may
// change a status. New passes need an exact generated inverse and two receipts.
export function checkStrict(part,index,recorded,observation,tx){
 assert.ok(['PASS','REVIEW','FAIL'].includes(recorded));
 assert.equal(tx.rollback_gate.verified,tx.status==='PASS');
 // The original transport receipt predicted a pass for #91 before the
 // stricter review baseline. Always check the current inverse and traffic
 // block, even when the current status happens to match that first pass.
 if(part==='transport'&&[73,74,91].includes(index)){
  assert.equal(recorded,index===91?'PASS':'REVIEW');
  assert.deepEqual(observation,[0,'ACCEPTED']);
  const {decision,factors,sha256}=tx.change_report;
  assert.equal(decision,'BLOCK');
  assert.equal(factors[0].code,index===91?'UDP_CLIENTSSL_REVIEW':'DNS_SCOPE');
  assert.equal(factors[0].points,80);
  const side=profiles.findIndex(m=>hash(modeledBaseline(m))===sha256.baseline);
  return checkAccepted(part,index,side,tx);
 }
 if(recorded===tx.status)return;
 if(tx.status==='PASS'){
  assert.equal(recorded,'REVIEW');
  assert.deepEqual(observation,[0,'ACCEPTED']);
  const side=profiles.findIndex(m=>hash(modeledBaseline(m))===tx.change_report.sha256.baseline);
  return checkAccepted(part,index,side,tx);
 }
 assert.ok(['PASS','REVIEW'].includes(recorded));
 assert.equal(tx.change_report.decision,'BLOCK');
 assert.ok(tx.findings.some(f=>f.code==='ROLLBACK_REQUIRED'));
 assert.equal(tx.status,'FAIL');
 const [exit,outcome,code]=observation;
 assert.equal(exit,1);
 const proof=refusalCodes[part]?.[index];
 if(proof){
  const [proposal,,codes]=proof;
  assert.equal(recorded,'REVIEW');
  assert.equal(tx.change_report.sha256.proposal,proposal);
  assert.ok(start.results.find(group=>group.part===part).rows.every(row=>
    row.strict[index]==='R'&&row.forecast[index]==='R'));
  for(const peer of readReceipt(part).reports)assert.deepEqual(peer[index],observation);
  const failures=Array.from(tx.findings).filter(f=>f.level==='FAIL'&&f.code!=='ROLLBACK_REQUIRED');
  assert.ok(failures.every(f=>f.scope?.startsWith('Modeled empty lab inventory only.')));
  assert.deepEqual([...new Set(failures.map(f=>f.code))],codes);
  return;
 }
 if(outcome==='INPUT_REJECTED'){
  // Only the historical decimal limit underflow/overflow cases and their
  // renamed controls changed from advisory review to a strict failure.
  assert.deepEqual(observation,[1,'INPUT_REJECTED']);
  assert.equal(recorded,'REVIEW');
  const member=part===3?[4,6]:part===4?[11,12]:['variants','followup'].includes(part)?[52,70]:[];
  const node=part===4?[20,21]:['variants','followup'].includes(part)?[71]:[];
  assert.ok(member.includes(index)||node.includes(index));
  const reason=node.includes(index)?'NODE_CONNECTION_LIMIT':'MEMBER_CONNECTION_LIMIT';
  assert.ok(tx.findings.some(f=>f.level==='FAIL'&&f.code===reason));
  return;
 }
 if(outcome==='SYNTAX_REJECTED'){
  assert.equal(recorded,'REVIEW');
  assert.ok([5,'variants','followup'].includes(part));
  const receipt=readReceipt(part);
  for(const peer of receipt.reports)assert.deepEqual(peer[index],[1,'SYNTAX_REJECTED']);
  assert.ok(tx.findings.some(f=>f.level==='FAIL'&&f.code==='AFM_LIST_FORMAT'&&
    f.scope?.startsWith('Modeled empty lab inventory only.')));
  return;
 }
 assert.equal(outcome,'MCPD_REJECTED');
 if(recorded==='REVIEW'&&confirmedDependency(part,index,code,tx))return;
 let reason;
 const variant=['variants','followup'].includes(part);
 const h2=(part===2&&index===183)||(part===4&&[31,35].includes(index))||(variant&&index===47);
 const fast=(part===2&&index===184)||(variant&&index===48)||(part==='transport'&&index===86);
 if(h2||fast){
  assert.equal(recorded,'REVIEW');
  assert.deepEqual(observation,[1,'MCPD_REJECTED',part==='transport'?'01070095':'01070734']);
  reason=h2?'HTTP2_TLS_COMPATIBILITY':'FASTL4_CONFLICT';
 }else if([2,'variants','followup'].includes(part)){
  assert.equal(recorded,'REVIEW');
  const [node,listener]=part===2?[136,178]:[36,45];
  assert.ok(index===node||index===listener);
  assert.equal(code,index===node?'0107003b':'01070096');
  reason=index===node?'ADDRESS_CONFLICT':'TCP_UDP_PROFILE';
 }else if(part==='constraints'){
  assert.ok([1,3,5,7,9,11].includes(index));
  reason=index<6?'RESERVED_VLAN_NAME':'UDP_TCP_PROFILE';
  assert.equal(code,index<6?'01070088':'01070734');
 }else{
  assert.equal(part,'transport');
  const protocolMismatch=[65,66,71,72,75,89,93,95,97,99,101].includes(index);
  assert.equal(code,index===87?'01070095':protocolMismatch?'01070096':'01070734');
  if(index<64&&index%2===1)reason='UDP_TCP_PROFILE';
  else if([65,71,75,77,79,85,87,93,95,97,99,101,103,105,107,109].includes(index))reason='UDP_TCP_PROFILE';
  else if([66,72,84,88,90,110].includes(index))reason='TCP_UDP_PROFILE';
  else if([89,111].includes(index))reason='UDP_HTTP_PROFILE';
  else if(index===98)reason='WEBSECURITY_HTTP_PROFILE';
  else assert.fail('Unexpected strict transport change at '+index);
 }
 assert.ok(tx.findings.some(f=>f.level==='FAIL'&&f.code===reason),part+' '+index+' needs '+reason);
}

export async function generate(native=false){
 assert.equal(receiptSum(),reviewed,'Review the paired results before publishing');
 const current=await predict(parts,native);
 const worker=hash(workerBytes());
 const src=readFileSync('public/offline-worker.js','utf8').replaceAll('\r\n','\n');
 const activeStrictWorker=hash(src);
 assert.equal(current.strict,activeStrictWorker);
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.tx=r};
 runInNewContext(src,ctx);
 const baselines=profiles.map(p=>hash(modeledBaseline(p)));
 assert.deepEqual(profiles,previous.profiles);
 assert.deepEqual(baselines,previous.baselines);
 assert.equal(worker,previous.worker);
 const {version,build}=previous;
 const seen=new Set(),lookup=new Map(),table=new Map(),times=[],changes={},activeStrict={};
 for(const [group,forecast] of current.results.entries()){
  const {part}=forecast;
  const record=await readObservation(part);
  assert.equal(record.version,version);
  assert.equal(record.build,build);
  assert.equal(record.worker,worker);
  assert.ok(!seen.has(record.evidence));
  seen.add(record.evidence);
  const {unknown,disagreements,strictConflicts}=comparePart(forecast,record);
  assert.deepEqual(strictConflicts,[]);
  assert.ok(forecast.rows.every(r=>!Object.hasOwn(r,'overrides')));
  assert.deepEqual(unknown,[]);
  assert.deepEqual(disagreements,[]);
  times.push(record.finished);
  const fixtures=selectCases('rc88-full-asm-'+part);
  for(const [i,{text:change,sha256}] of fixtures.entries()){
   const tuple=[group],old=previous.lookup[sha256];
   assert.equal(hash(change),sha256);
   assert.equal(!!old,Number.isInteger(part));
   if(old)assert.equal(old[0],part);
   for(const [p,modules] of profiles.entries()){
    const [,result,...codes]=record.reports[p][i];
    const recorded=record.predictions[p][i];
    const active=forecast.rows[p].strict[i];
    if(old){
     const [template,original,earlier,status]=previous.results[old[p+1]];
     assert.equal(result,original);
     assert.equal(status,recorded);
     if(codes.join()!==earlier.join()){
      assert.equal(template,false);
      assert.equal(result,'MCPD_REJECTED');
      assert.deepEqual([...codes,...earlier].sort(),['01020036','01020056']);
      const number=fixtures[i].index;
      assert.ok([267,928].includes(number));
      const fix=fixtures.findIndex(r=>r.index===number-2);
      assert.ok(fix>=0);
      const repaired=fixtures[fix].text;
      assert.notEqual(repaired,change);
      if(number===267)assert.equal(repaired,change.replace('pool /Common/qa_absent ','pool /Common/qa_pool '));
      else assert.equal(repaired.replace(/^ltm pool \/Common\/qa_origin .* monitor \/Common\/https }\n/m,''),change);
      for(const rows of record.reports)assert.deepEqual(rows[fix],[0,'ACCEPTED']);
      changes[sha256+'-'+p]=[codes[0],fixtures[fix].index];
     }
     if(template&&active!==status[0]){
      assert.deepEqual([part,i,active,result,codes],[5,88,'F','MCPD_REJECTED',['01071381']]);
      assert.ok(change.includes('@EPHEMERAL@'));
     }else if(template){
      assert.equal(status[0],active);
      continue;
     }
    }
    if(part!==5||i!==88)assert.ok(!change.includes('@EPHEMERAL@'));
    const base=modeledBaseline(modules);
    ctx.tx=null;
    await ctx.onmessage({data:{mode:1,target:version,network:'',base,change,strict:true}});
    const {tx}=ctx;
    assert.equal(tx.change_report.sha256.proposal,sha256);
    assert.equal(tx.change_report.sha256.baseline,baselines[p]);
    assert.equal(tx.status[0],active);
    checkStrict(part,i,recorded,record.reports[p][i],tx);
    const warnings=[...new Set(Array.from(tx.findings,r=>r.code))];
    if(old){
     const prior=previous.results[old[p+1]][4];
     if(tx.status===recorded){
      if(warnings.join()===prior.join())continue;
      // These listeners already failed the ASM HTTP dependency. The
      // transport check now diagnoses web security without HTTP too.
      assert.equal(part,3);
      assert.ok([148,156,164,172].includes(i));
      assert.equal(result,'MCPD_REJECTED');
      assert.equal(tx.status,'FAIL');
      assert.equal(warnings.filter(c=>c==='WEBSECURITY_HTTP_PROFILE').length,1);
      assert.deepEqual(warnings.filter(c=>c!=='WEBSECURITY_HTTP_PROFILE'),prior);
     }
     activeStrict[sha256+'-'+p]=[tx.status,warnings];
     continue;
    }
    const key=JSON.stringify([false,result,codes,tx.status,warnings,[],false]);
    if(!table.has(key))table.set(key,table.size);
    tuple.push(table.get(key));
   }
   if(!old){
    assert.ok(!lookup.has(sha256)&&tuple.length===3);
    lookup.set(sha256,tuple);
   }
  }
 }
 assert.equal(lookup.size,748);
 assert.equal(Object.keys(activeStrict).length,453);
 const data={version,build,worker,activeStrictWorker,activeStrict,profiles,baselines,times,changes,
  results:[...table.keys()].map(k=>JSON.parse(k)),lookup:Object.fromEntries(lookup)};
 return '// Generated from paired validation-only receipts by scripts/rc91-matrix-index.mjs.\nexport default '+JSON.stringify(data)+';\n';
}
if(import.meta.main){
 const file='public/rc91-matrix-data.mjs';
 const text=await generate(process.argv.includes('--native'));
 if(process.argv.includes('--write'))writeFileSync(file,text);
 else assert.equal(readFileSync(file,'utf8').replaceAll('\r\n','\n'),text);
}
