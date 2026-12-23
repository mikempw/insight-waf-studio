// Replay only. A control is never evidence that the rejected proposal passed.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {DatabaseSync} from 'node:sqlite';
import {groups} from './rc29-module-groups.mjs';
import {refresh} from './rc30-coverage.mjs';

const read=batch=>JSON.parse(readFileSync(new URL(batch+'.json',import.meta.url),'utf8'));
function resolve(db,ref){
 const numbered=/^([\w-]+) #(\d+)$/.exec(ref);
 const labelled=/^([\w-]+) \/ (.+) \/ (\d+)$/.exec(ref);
 assert.ok(numbered||labelled,'Malformed evidence '+ref);
 const batch=(numbered??labelled)[1];
 const data=read(batch);
 const rows=batch==='rc29-provisioned'
   ?Object.values(groups).flatMap(({levels,inputs})=>Object.keys(inputs).map(module=>({
      module,index:0,sha256:data[module],status:'ACCEPTED',version:'17.5.1.6',build:'0.0.25',provisioned:levels
    })))
   :data.rows??data;
 // A labelled reference uses the original module index, not capture order.
 let ordinal;
 if(numbered)ordinal=Number(numbered[2]);
 else{
   const matches=rows.flatMap((r,n)=>r.module===labelled[2]&&r.index===Number(labelled[3])?[n]:[]);
   assert.equal(matches.length,1,ref);
   [ordinal]=matches;
 }
 const row=rows[ordinal];
 assert.equal(row?.status,'ACCEPTED',ref);
 const target=db.prepare('SELECT * FROM observations JOIN cases ON id=case_id WHERE batch=? AND ordinal=?').get(batch,ordinal);
 assert.equal(target.status,row.status,ref);
 assert.equal(target.sha,row.sha256??row.templateSha256,ref);
 assert.equal(target.version,row.version??data.version,ref);
 assert.equal(target.build,row.build??data.build,ref);
 assert.equal(target.provisioned,[...(row.provisioned??data.provisioned)].join(','),ref);
 return target;
}

test('all rejected proposals retain exact, separately classified corrective evidence',async t=>{
 const db=new DatabaseSync(':memory:');
 try{
   const {engine}=await refresh(db);
   const query=(sql,...params)=>db.prepare(sql).all(...params);
   const map=query("SELECT o.batch,o.ordinal,o.case_id,m.kind,t.sha,a.control FROM observations o JOIN remedies m USING(batch,ordinal) LEFT JOIN cases t ON t.id=m.control LEFT JOIN alternatives a USING(batch,ordinal) WHERE o.status GLOB '*_REJECTED' ORDER BY o.batch,o.ordinal");
   // Pin each source in its own context and the corrected payload. A stronger
   // same-payload control can replace a cross-provisioning reference.
   assert.equal(createHash('sha256').update(JSON.stringify(map)).digest('hex'),
     '33c14b61bf2615bb84f4e0fb033efaff6d26cfcde5371bb83e36b0a0e29fa136');
   for(const ref of ['ve-verdicts #36','ve-verdicts #40','ve-enabled #15','ve-enabled #23','rc29-provisioned #9'])resolve(db,ref);
   const rows=query("SELECT o.*,c.*,m.control,m.evidence,m.kind,m.reason,a.control alternate,a.evidence second FROM observations o JOIN cases c ON o.case_id=c.id LEFT JOIN remedies m USING(batch,ordinal) LEFT JOIN alternatives a USING(batch,ordinal) WHERE o.status GLOB '*_REJECTED'");
   assert.equal(rows.length,339);
   assert.equal(new Set(rows.map(r=>r.case_id)).size,337);
   assert.equal(new Set(rows.map(r=>r.sha)).size,313);
   const groups={ACCEPTED:new Set(),DISCARDED:new Set(),LIVE_ONLY:new Set()};
   const weaker=[],alternateContext=[],templates=[];
   for(const r of rows){
     const key=r.batch+' #'+r.ordinal;
     assert.ok(r.reason?.trim()&&r.evidence&&Object.hasOwn(groups,r.kind),key);
     groups[r.kind].add(r.case_id);
     if(r.kind!=='ACCEPTED'){
       assert.equal(r.control,null,key);
       const workspace=r.label==='ilx';
       const name=workspace?'rc29-ilx-lifecycle':r.label==='afm'?'rc29-afm':'rc29-dns-transaction';
       const proof=read(name);
       assert.equal(r.evidence,name+' / '+(workspace?'empty workspace':proof.module??proof.component)+' / 0');
       assert.equal(proof.version,r.version);
       assert.equal(proof.build,r.build);
       assert.equal(proof.proposalVerified,false);
       if(workspace){
         assert.equal(r.kind,'LIVE_ONLY');
         assert.equal(proof.dryRunSafe,false);
         assert.equal(proof.pluginCount,0);
         assert.ok(proof.observations.at(-1).configurationMatch);
       }else{
         assert.equal(r.kind,'DISCARDED');
         assert.equal(proof.mode,'transaction-validate-only');
         assert.ok(proof.unchanged&&proof.discarded);
       }
       continue;
     }
     for(const [control,ref] of [[r.control,r.evidence],...(r.alternate?[[r.alternate,r.second]]:[])]){
       const dest=resolve(db,ref);
       assert.equal(dest.id,control,key);
       assert.notEqual(dest.sha,r.sha,key);
       assert.equal(dest.version,r.version,key);
       assert.equal(dest.build,r.build,key);
       if(dest.template)templates.push(key);
       if(dest.provisioned!==r.provisioned){
         const exact=query("SELECT o.batch,o.ordinal FROM observations o JOIN cases c ON c.id=o.case_id WHERE c.sha=? AND c.version=? AND c.build=? AND c.provisioned=? AND o.status='ACCEPTED'",dest.sha,r.version,r.build,r.provisioned);
         (exact.length?alternateContext:weaker).push(key);
       }
     }
   }
   assert.deepEqual(Object.values(groups).map(g=>g.size),[326,7,4]);
   assert.equal(templates.length,7);
   assert.deepEqual(alternateContext,[]);
   const pins=read('rc30-pins');
   const gaps={
     'rc41-primary':['ve-verdicts #30','ve-verdicts #31','ve-verdicts #32','ve-verdicts #34'],
     'rc41-mixed':['ve-enabled #4','ve-enabled #5','ve-enabled #6','ve-enabled #7','ve-enabled #8'],
     'rc41-link':['ve-enabled #19','ve-enabled #20']
   };
   assert.deepEqual(weaker.slice().sort(),Object.entries(gaps).flatMap(([key,missing])=>pins[key]?[]:missing).sort());
   t.diagnostic(JSON.stringify({differentContextOnly:weaker,sameContextAlsoAvailable:alternateContext,ephemeralTemplates:templates}));
   const summary=query("SELECT o.status,r.verdict,count(distinct o.case_id) n FROM observations o LEFT JOIN replay r ON r.case_id=o.case_id AND r.engine=? GROUP BY 1,2",engine);
   t.diagnostic(JSON.stringify(summary));
   for(const {status,verdict} of summary){
     if(status==='INCONCLUSIVE')assert.equal(verdict,null);
     else if(status==='ACCEPTED')assert.ok(['PASS','REVIEW'].includes(verdict));
     else if(status.endsWith('_WARNING'))assert.equal(verdict,'REVIEW');
     else assert.ok(['FAIL','REVIEW'].includes(verdict));
   }
   assert.deepEqual(query("SELECT c.sha FROM cases c JOIN observations o ON c.id=o.case_id LEFT JOIN replay r ON r.case_id=c.id AND r.engine=? GROUP BY c.sha,c.version,c.build HAVING count(DISTINCT o.status)>1 OR count(DISTINCT o.code)>1",engine),[]);
   // Identical text can have different modeled outcomes across provisioning contexts.
   assert.deepEqual(query("SELECT c.sha FROM cases c JOIN replay r ON r.case_id=c.id WHERE r.engine=? GROUP BY c.sha,c.version,c.build,c.provisioned HAVING count(DISTINCT r.verdict)>1",engine),[]);
   // Simulate a prior cache with valid but weaker provisioning and a stale alternate.
   db.exec(`UPDATE remedies SET control=(SELECT case_id FROM observations WHERE batch='rc29-dns' AND ordinal=3),
     evidence='rc29-dns / dns / 3' WHERE batch='ve-verdicts' AND ordinal=39;
     UPDATE alternatives SET evidence='stale' WHERE batch='rc30-modes'`);
   await refresh(db);
   assert.equal(query("SELECT evidence FROM remedies WHERE batch='ve-verdicts' AND ordinal=39")[0].evidence,'ve-verdicts #40');
   assert.deepEqual(query("SELECT * FROM alternatives WHERE evidence='stale'"),[]);
 }finally{db.close()}
});
