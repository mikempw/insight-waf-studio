import {attachPlatform} from './rc47-evidence.mjs';
import {attachRecovery} from './rc46-evidence.mjs';
import {checkpoint} from './qualification-checkpoint.mjs';
import {teardown} from './qualification-recovery.mjs';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {actionFor} from './qualification-actions.mjs';
import {DatabaseSync} from 'node:sqlite';
import {writeFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import platformChecks from './rc40-platform.json' with {type:'json'};
import controls from './rc31-operational.json' with {type:'json'};
import {selectCases} from './ve-corpus.mjs';
import {refresh,validateRecord} from './rc30-coverage.mjs';

const veWorkflows={
 "rc32-ltm": "LTM",
 "rc33-dns": "DNS + LTM",
 "rc34-asm": "ASM + LTM",
 "rc35-afm": "AFM + LTM",
 "rc36-cross": "AFM + ASM + DNS + LTM",
 "rc38-apm": "APM + LTM"
};
function workflow(batch,label){
 if(Object.hasOwn(veWorkflows,batch))return veWorkflows[batch];
 if(batch==='rc41-primary'||batch==='rc41-mixed')return 'APM';
 if(batch==='rc41-link')return 'LC';
 const key=label.split('/')[0];
 if(batch.startsWith('ve-')||['rc29-provisioned','rc29-historical'].includes(batch))
   return ({gtm:'DNS','ltm-dns':'DNS + LTM',net:'Network',cm:'HA',irules:'iRules',ilx:'iRules LX'})[key]??key.toUpperCase();
 if(batch==='rc29-network')return 'Network';
 if(batch==='rc29-waf-dns')return 'ASM + DNS + LTM';
 if(/combined|dns-ltm/.test(batch))return 'DNS + LTM';
 if(batch.includes('dns'))return 'DNS';
 if(/access|apm/.test(batch))return 'APM';
 if(batch.includes('firewall'))return 'AFM + LTM';
 if(batch.includes('afm'))return 'AFM';
 if(/bound|web/.test(batch)||key==='waf')return 'ASM + LTM';
 if(/asm|waf/.test(batch))return 'ASM';
 return 'LTM';
}
export async function snapshot(){
 const db=new DatabaseSync(':memory:');
 try{
  const guidance=new Map(),recovery=new Map(),inputs=new Map();
  const report=await refresh(db,(id,findings,coverage,text)=>{
   recovery.set(id,text);
   const reasons=findings.filter(f=>f.code!=='ROLLBACK_REQUIRED');
   assert.ok(reasons.length,'Missing review rationale for '+id);
   for(const finding of reasons.filter(f=>f.code==='OPAQUE')){
    finding.remediation=actionFor(finding.object);
    assert.ok(finding.remediation,'Unclassified opaque review for '+finding.object);
   }
   if(reasons.some(f=>f.code==='STRICT_COVERAGE')){
    assert.ok(coverage?.gaps?.length);
    for(const gap of coverage.gaps){
     const message=gap.kind==='asm policy'
       ?'The ASM declaration has partial coverage. Inspect the exported WAF policy, activation, enforcement mode and recovery copy before attaching it.'
       :'Review '+gap.kind+' with its referenced objects and recovery data.';
     reasons.push({object:gap.object,message});
    }
   }
   guidance.set(id,[...new Set(reasons.map(f=>[f.object,f.message,f.remediation].filter(Boolean).join(' � ')))]);
  },(id,text)=>inputs.set(id,text));
  const worker={TextEncoder,TextDecoder,atob,postMessage:r=>worker.result=r};
  runInNewContext(readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8'),worker);
  for(const [id,change] of recovery){
   const undo=teardown(change);
   recovery.set(id,false);
   if(!undo)continue;
   worker.result=null;
   await worker.onmessage({data:{mode:9,strict:true,base:'sys global-settings { hostname lab.example.invalid }\n',
    network:'',change,target:id.split('/')[0]+'\n'+undo}});
   const r=worker.result;
   assert.equal(r.status,'REVIEW',id);
   assert.equal(r.manual_rollback.status,'REVIEW',id);
   assert.equal(r.manual_rollback.matches_baseline,true,id);
   assert.equal(r.rollback_gate.verified,false,id);
   assert.equal(r.native_verified,false,id);
   recovery.set(id,true);
  }
  const fields={};
  for(const {path,fields:options} of db.prepare('SELECT * FROM topics ORDER BY path').all()){
   const name=path.split(' ')[0];
   fields[name]=(fields[name]??0)+Object.keys(JSON.parse(options)).length;
  }
  const rows=db.prepare(`SELECT o.batch,o.ordinal,o.label,c.id,o.status,o.code,r.verdict,r.rollback,r.findings,
    m.kind,m.reason,m.evidence,m.control,a.control second,a.evidence alternative FROM observations o JOIN cases c ON c.id=o.case_id
    LEFT JOIN replay r ON r.case_id=c.id AND r.engine=? LEFT JOIN remedies m USING(batch,ordinal)
    LEFT JOIN alternatives a USING(batch,ordinal) ORDER BY o.batch,o.ordinal`).all(report.engine);
  const cases=new Map();
  for(const row of rows){
   const {batch,ordinal,label,id,status,code,verdict,rollback,findings,kind,reason,evidence,alternative}=row;
   const [version,build,modules]=id.split('/');
   const item=cases.get(id)??{version,build,modules,status,verdict,rollback,findings:JSON.parse(findings)??[],guidance:guidance.get(id)??[],structural:recovery.get(id)??null,sources:[]};
   assert.equal(item.status,status);
   item.sources.push([workflow(batch,label),batch+' #'+ordinal,label,code,kind,reason,evidence,alternative]);
   cases.set(id,item);
  }
  assert.equal(cases.size,report.cases);
  for(const [id,item] of cases){
   if(item.status==='ACCEPTED'&&!item.sources.every(s=>s[0]==='VCMP')){
    item.checkpoint=await checkpoint(worker,id,inputs.get(id));
   }
  }
  for(const row of rows.filter(r=>r.status.endsWith('_REJECTED'))){
   const item=cases.get(row.id);
   const remedies=item.remedies??=[];
   for(const [id,reference] of [[row.control,row.evidence],[row.second,row.alternative]]){
    if(!reference||remedies.some(r=>r.reference===reference))continue;
    if(!id){
     assert.ok(['DISCARDED','LIVE_ONLY'].includes(row.kind));
     remedies.push({reference,kind:row.kind,reason:row.reason});
     continue;
    }
    const target=cases.get(id);
    assert.equal(target.status,'ACCEPTED');
    const sameContext=id.split('/').slice(0,3).join('/')===row.id.split('/').slice(0,3).join('/');
    remedies.push({reference,kind:'ACCEPTED',reason:row.reason,sameContext,
     target:target.sources[0][1],rollback:target.rollback===1,modules:target.modules});
   }
   assert.ok(remedies.length);
  }
  validateRecord(controls,'operational');
  const fixtures=selectCases('operational');
  let linked=0;
  for(const [index,row] of controls.rows.entries()){
   assert.equal(row.status,'ACCEPTED');
   const {version,build,provisioned}=controls;
   const item=cases.get([version,build,provisioned.join(','),row.sha256].join('/'));
   assert.equal(item.status,'ACCEPTED');
   const text=fixtures[index].text;
   const alternative=text.replace(/interval 0 timeout 16|interval 5 timeout 0/,'interval 5 timeout 16')
     .replace(/min-active-members [0-9]+/,'min-active-members 2')
     .replace(/(rate-limit-(?:src|dst)-mask) [0-9]+/,'$1 32');
   if(alternative===text){
    assert.equal(item.rollback,1);
    continue;
   }
   const control=fixtures.findIndex(r=>r.text===alternative);
   assert.ok(control>=0);
   assert.equal(item.verdict,'REVIEW');
   item.guidance.push('Recorded alternative � '+fixtures[control].module+' � rc31-operational #'+control+
    ' � Accepted by verify-merge with offline rollback. Confirm the changed service behavior before use.');
   linked++;
  }
  assert.equal(linked,29);
  validateRecord(platformChecks,'rc40-platform');
  const repeats=new Map(platformChecks.rows.map((r,i)=>{
   assert.equal(r.status,'ACCEPTED');
   return [r.sha256,i];
  }));
  const matched=new Set();
  for(const [id,item] of cases){
   if(item.structural!==false||item.sources.every(s=>s[0]==='VCMP'))continue;
   const index=repeats.get(id.split('/').at(-1));
   assert.ok(Number.isInteger(index),'Unclassified platform declaration '+id);
   const exact=item.modules===platformChecks.provisioned.join(',')&&item.version===platformChecks.version&&item.build===platformChecks.build;
   if(exact)matched.add(index);
   item.guidance.push('RC40 platform #'+index+' accepted by verify-merge on ASM and LTM. '+
     (exact?'Same build and provisioning.':'Different provisioning. Retain the original observation for this context.')+
     ' That verify-merge run did not apply the change. See separate VE recovery evidence for later exercises.');
  }
  assert.equal(matched.size,7);
  attachRecovery(cases,inputs);
  attachPlatform(cases);
  return {engine:report.engine,topics:report.topics,fields,rows:[...cases.values()]};
 }finally{db.close()}
}
if(import.meta.main)writeFileSync('public/qualification-data.mjs','export default '+JSON.stringify(await snapshot())+';\n');
