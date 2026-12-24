// Node 24, offline only. Compare the manual replay trace with the RC46
// fixture's ordered cleanup. The archive contains no per-command transcript.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {fixtures} from '../test/rc46-lab.mjs';
import removals from '../test/rc46-recovery.json' with {type:'json'};
import {teardown} from '../test/qualification-recovery.mjs';
import {replayBase} from '../test/rc30-coverage.mjs';
import {lookupMcpd} from '../public/rc88-mcpd-index.mjs';
import snapshot from '../public/qualification-data.mjs';
import {reviewBindings} from '../test/rc88-review-bindings.mjs';
import {restoredBytes} from './rc88-review-inverse.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const pins={
 'rc46-lab.mjs':'feabe2c04fbe1f9118993531d11d266c12d17ff10faaac72f053c2c65a1bcee9',
 'rc46-lab.sh':'4e23b03a42f4f869fa484cd87a02cb13d574c0a35d10f19e8ff9af508bf2cf48',
 'rc46-recovery.json':'ac16693ed025ed06d0fb721706867c8cbf5ea2e2098f025a505bb18d90613ecc',
 'qualification-recovery.mjs':'978003daf59066be655cb2b0a155206b0277aad50e3fa6980e3b21eb757b9f61'
};

export function compareRemoval(id,fixture,records,trace){
 assert.equal(fixture.id,id);
 assert.equal(fixture.modules,id.split('/')[2]);
 assert.equal(hash(fixture.text),id.split('/')[3]);
 assert.ok(!fixture.text.includes('@EPHEMERAL@'));
 const planned=fixture.undo;
 assert.ok(planned.length&&new Set(planned).size===planned.length);
 assert.deepEqual(records.filter(([key])=>key===id),[[id,'live',planned.length]]);
 const replayed=trace.map(({action,object,status,step,line},i)=>{
  assert.deepEqual([action,status,step,line],['delete','STAGED',i+1,i+1]);
  return action+' '+object;
 });
 assert.deepEqual(replayed,planned);
 assert.equal(planned.join('\n'),teardown(fixture.text));
 const asm=fixture.text.startsWith('asm policy ');
 assert.equal(asm,planned.some(s=>s.startsWith('delete asm policy ')));
 // See rc46-lab.sh cleanup(), then the separate publication reconciliation.
 return {objects:planned.length,orderMatched:true,sequenceSha256:hash(JSON.stringify(planned)),
  method:'live',transcriptAvailable:false,asmReconciliation:asm?'POSSIBLE_NOT_RECORDED':'NOT_APPLICABLE'};
}

export async function serviceRemovalAudit(){
 for(const [file,pin] of Object.entries(pins)){
  const bytes=readFileSync(new URL('../test/'+file,import.meta.url),'utf8').replaceAll('\r\n','\n');
  assert.equal(hash(bytes),pin,'Reconcile archived procedure before rerunning this comparison');
 }
 const bindings=await reviewBindings(),lab=await fixtures(),cases=[];
 const bytes=readFileSync(new URL('../test/recorded-rc88/offline-worker.js',import.meta.url));
 assert.equal(hash(bytes),bindings.worker);
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(bytes.toString(),ctx);
 const {version,build,worker}=bindings;
 for(const row of bindings.rows.filter(r=>r.scope==='CHANGED_SERVICE')){
  const {profile:modules,original:proposalSha256}=row;
  assert.notEqual(proposalSha256,row.syntheticControl.proposal);
  const id=[version,build,modules,proposalSha256].join('/');
  const matches=lab.filter(f=>f.id===id);
  assert.equal(matches.length,1);
  const [fixture]=matches;
  const base=replayBase(id),change=fixture.text,undo=teardown(change);
  const query={version,build,modules,proposalSha256,baselineSha256:hash(base)};
  const hit=lookupMcpd(query);
  assert.ok(hit?.exact&&hit.native==='ACCEPTED'&&hit.strict==='REVIEW'&&!hit.rollback);
  const item=snapshot.rows[hit.rowIndex];
  assert.equal(item.reviewAction,'alternative');
  ctx.result=null;
  await ctx.onmessage({data:{mode:9,strict:true,base,change,network:'',target:version+'\n'+undo}});
  const result=structuredClone(ctx.result);
  const {manual_rollback:manual,rollback_gate:gate,change_report:report}=result;
  assert.deepEqual([result.native_verified,result.strict,result.forward_status,result.status,report.decision],
   [false,true,'REVIEW','REVIEW','BLOCK']);
  assert.deepEqual([report.sha256.baseline,report.sha256.proposal,report.sha256.rollback],
   [query.baselineSha256,proposalSha256,hash(undo)]);
  assert.deepEqual([manual.status,manual.matches_baseline,manual.residual_objects],['REVIEW',true,[]]);
  assert.deepEqual(gate,{required:true,source:'supplied',status:'BLOCKED',verified:false});
  const proof=compareRemoval(id,fixture,removals,manual.steps);
  assert.deepEqual(item.nativeRecovery,{method:proof.method,objects:proof.objects});
  assert.ok(restoredBytes(base,change,undo,result).equals(Buffer.from(base)));
  const {gap_count,gaps,truncated}=manual.coverage;
  assert.ok(!truncated&&gap_count>0&&gaps.length===gap_count);
  assert.ok(gaps.every(g=>g.removed&&fixture.undo.includes('delete '+g.object)));
  assert.ok(result.findings.some(f=>f.phase==='rollback'&&f.code==='STRICT_COVERAGE'));
  const causes=[...new Set(gaps.flatMap(g=>g.codes))].sort();
  assert.deepEqual(causes,hit.warnings.filter(c=>c!=='ROLLBACK_REQUIRED').sort());
  cases.push({case:row.case,fixture:lab.indexOf(fixture),modules,proposalSha256,baselineSha256:query.baselineSha256,
   inverseSha256:hash(undo),...proof,deletedObjectFindings:causes,strict:'REVIEW',status:'HOLD',
   rollbackVerified:false,serviceVerified:false});
 }
 assert.equal(cases.length,47);
 assert.equal(new Set(cases.map(c=>c.fixture)).size,47);
 return {version,build,worker,status:'HOLD',freshDeviceEvidence:false,rollbackVerified:false,
  serviceVerified:false,deploymentEnabled:false,exactProfileRemovals:cases.length,
  orderedDeletes:cases.reduce((n,c)=>n+c.objects,0),
  possiblePublicationCleanup:cases.filter(c=>c.asmReconciliation==='POSSIBLE_NOT_RECORDED').length,
  limitations:[
   'RC46 records the original declaration, build, profile, method and count. The ordered comparison uses the pinned fixture recipe. No transcript establishes the exact commands executed.',
   'ASM publication may have required additional reconciliation. The recorded receipt does not identify which runs needed it.',
   'The synthetic replay restored the modeled object list. Strict coverage retains findings on deleted objects. Runtime service, interruption recovery and customer state remain unverified.',
   'Changing a declaration, baseline or profile requires its own validation. The original receipt cannot qualify the corrected alternative.'
  ],cases};
}
if(import.meta.main)console.log(JSON.stringify(await serviceRemovalAudit(),null,2));
