import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {acceptedInventory} from '../scripts/rc91-accepted-inventory.mjs';
import {start,inverseProof} from '../scripts/rc91-review-baseline.mjs';
import {parts,profiles} from '../scripts/rc91-matrix.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {matrixLookup} from '../public/rc88-full-lookup.mjs';
import {selectCases} from './ve-corpus.mjs';

const hash=value=>createHash('sha256').update(value).digest('hex');
const sum=table=>Object.values(table).reduce((n,v)=>n+v,0);
const {summary,proposals}=await acceptedInventory();
const rows=proposals.flatMap(p=>p.observations);

test('all fourteen receipts bind each review to one exact profile and proposal or a marked template',()=>{
 assert.equal(summary.parts,14);
 assert.equal(summary.scanned,4202);
 assert.equal(summary.accepted,2734);
 assert.equal(summary.observations,837);
 assert.equal(summary.distinctProposals,456);
 assert.equal(proposals.length,summary.distinctProposals);
 assert.equal(rows.length,summary.observations);
 assert.deepEqual(summary.byProfile,{'asm,ltm':411,'apm,ltm':426});
 assert.equal(sum(summary.byPart),837);
 assert.equal(proposals.filter(p=>p.observations.length===2).length,381);
 const bindings=new Map(proposals.map(p=>[p.proposalSha256,p]));
 assert.equal(bindings.size,proposals.length);
 const original=[0,0],verified=[0,0];
 let count=0;
 for(const part of parts){
  const receipt=JSON.parse(readFileSync('test/rc91-ve-matrix-'+part+'.json'));
  const frozen=start.results.find(r=>r.part===part);
  assert.equal(receipt.inputs,frozen.inputs);
  for(const [ordinal,fixture] of selectCases('rc88-full-asm-'+part).entries()){
   const proposal=bindings.get(fixture.sha256);
   for(const [p,modules] of profiles.entries()){
    const baselineSha256=hash(modeledBaseline(modules));
    const ref=matrixLookup({version:receipt.version,build:receipt.build,modules,
     baselineSha256,proposalSha256:fixture.sha256});
    const hits=proposal?.observations.filter(o=>o.modules===modules)??[];
    const previous=receipt.reports[p][ordinal][1]==='ACCEPTED'&&frozen.rows[p].strict[ordinal]==='R';
    if(previous)original[p]++;
    const replayed=Boolean(inverseProof(part,ordinal)?.[2]&(1<<p));
    if(replayed){
     assert.ok(previous&&ref.exact&&!ref.template&&!ref.eligible);
     assert.deepEqual([ref.native,ref.strict,ref.rollback],['ACCEPTED','PASS',true]);
     verified[p]++;
    }
    const expected=previous&&!replayed;
    assert.equal(expected,ref.native==='ACCEPTED'&&ref.strict==='REVIEW');
    assert.equal(hits.length,Number(expected));
    if(!expected)continue;
    count++;
    assert.equal(proposal.part,part);
    assert.equal(proposal.ordinal,ordinal);
    assert.equal(proposal.evidence,receipt.evidence);
    assert.equal(Date.parse(proposal.recordedAt),receipt.finished);
    assert.equal(proposal.template,ref.template);
    assert.equal(hits[0].exact,!ref.template);
    assert.equal(hits[0].baselineSha256,baselineSha256);
    assert.deepEqual(hits[0].blockers,ref.warnings.filter(c=>c!=='ROLLBACK_REQUIRED').sort());
   }
  }
 }
 assert.equal(count,rows.length);
 assert.deepEqual(original,[508,488]);
 assert.deepEqual(verified,[97,62]);
 assert.equal(count+sum(verified),996);
});

test('overlapping findings and provision gaps remain distinct from review and object counts',()=>{
 assert.equal(summary.singleBlocker,510);
 assert.equal(summary.multipleBlockers,327);
 assert.equal(sum(summary.blockerSets),837);
 assert.equal(summary.findingOccurrences,2085);
 assert.equal(summary.objects,4122);
 assert.equal(summary.objectGaps,1863);
 assert.equal(sum(summary.byGapKind),summary.objectGaps);
 assert.equal(summary.indexedOnly,804);
 assert.equal(summary.withProvisionGaps,825);
 assert.equal(summary.missingProvisionFlags.gtm,354);
 assert.equal(summary.missingProvisionFlags.swg,36);
 assert.equal(summary.byBlocker.OPAQUE.observations,550);
 assert.equal(summary.byBlocker.OPAQUE.alone,255);
 assert.equal(summary.byBlocker.DNS_SCOPE.observations,354);
 assert.equal(summary.byBlocker.ASM_ASSOCIATION.observations,21);
 assert.equal(summary.byBlocker.ASM_DISABLED.observations,1);
 const asm=rows.filter(o=>o.blockers.some(code=>['ASM_ASSOCIATION','ASM_DISABLED'].includes(code)));
 assert.equal(asm.length,22);
 assert.ok(asm.every(o=>o.modules==='apm,ltm'&&o.missingProvisionFlags.includes('asm')&&o.blocked));
 assert.equal(summary.byBlocker.ROLLBACK_REQUIRED,undefined);
 for(const [code,group] of Object.entries(summary.byBlocker)){
  const affected=o=>o.blockers.includes(code);
  assert.equal(group.observations,rows.filter(affected).length);
  assert.equal(group.distinctProposals,proposals.filter(p=>p.observations.some(affected)).length);
  assert.equal(group.alone+group.overlapping,group.observations);
  assert.equal(group.findings,rows.reduce((n,o)=>n+(o.findings[code]??0),0));
 }
 for(const o of rows){
  assert.ok(o.gaps.length&&o.gaps.length<=o.objects);
  assert.equal(o.indexedOnly,o.gaps.filter(g=>g.indexedOnly).length);
  assert.ok(o.gaps.every(g=>/^[a-f0-9]{64}$/.test(g.objectSha256)));
  assert.equal(new Set(o.gaps.map(g=>g.objectSha256)).size,o.gaps.length);
  assert.ok(o.missingProvisionFlags.every(m=>!o.modules.split(',').includes(m)));
 }
});

test('a supplied inverse never turns structural restoration into a verified recovery',()=>{
 assert.equal(summary.templates,2);
 assert.equal(summary.templateProposals,1);
 assert.equal(summary.structuralMatches,793);
 assert.equal(summary.missingInverseEvidence,44);
 assert.deepEqual(summary.byInverse,{STRUCTURAL_ONLY:793,MISSING_PRIOR:42,UNSUPPORTED:2});
 assert.equal(summary.negativeControls,793);
 for(const item of [summary,...rows]){
  assert.equal(item.blocked,true);
  assert.equal(item.status,'HOLD');
  assert.equal(item.freshDeviceEvidence,false);
  for(const key of ['deploymentEnabled','eligible','nativeVerified','rollbackVerified'])assert.equal(item[key],false);
 }
 for(const o of rows){
  assert.equal(o.strict,'REVIEW');
  const proof=o.inverse;
  assert.equal(proof.structuralMatch,proof.outcome==='STRUCTURAL_ONLY');
  if(!o.exact)assert.equal(proof.outcome,'UNSUPPORTED');
  if(proof.structuralMatch){
   assert.match(proof.inverseSha256,/^[a-f0-9]{64}$/);
   assert.ok(proof.negativeControls>0);
  }else assert.equal(proof.inverseSha256,null);
 }
 assert.doesNotMatch(JSON.stringify({summary,proposals}),/\/Common\/|@EPHEMERAL@|password|private.?key|secret|delete ltm|create ltm|modify ltm|\.invalid/i);
});

test('the inventory refuses arbitrary inputs and a different worker identity',async()=>{
 await assert.rejects(acceptedInventory({}),/Only fixed matrix/);
 const child=spawnSync(process.execPath,['--input-type=module','-e',[
  "import assert from 'node:assert/strict';",
  "import matrix from './public/rc91-matrix-data.mjs';",
  "import {acceptedInventory} from './scripts/rc91-accepted-inventory.mjs';",
  "matrix.activeStrictWorker='0'.repeat(64);",
  "await assert.rejects(acceptedInventory(),{code:'ERR_ASSERTION',expected:matrix.activeStrictWorker});"
 ].join('\n')],{encoding:'utf8',timeout:15000});
 assert.equal(child.status,0,child.stderr);
});
