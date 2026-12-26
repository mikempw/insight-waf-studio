import test from 'node:test';
import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {compareResize,projection,resizeScript,restoredLayout,restoredAt114} from './rc91-resize-trace.mjs';
import {requireMatch} from './rc91-local-admission.mjs';
const sha=s=>createHash('sha256').update(s).digest('hex');
const disk=`sys disk logical-disk TEST {
    size 116736
    vg-free 40156
    vg-in-use 76360
}
`;
const protectedLine='    passphrase $M$fixture\n';
const sample=disk+'sys file ssl-key fixture {\n'+protectedLine+'}\nsys provision ltm {\n    level nominal\n}\n';
const adjusted=sample.replace('116736','115712').replace('40156','39132');
const layout=sha(adjusted.replace(protectedLine,''));
const snapshot=text=>['17.5.1.6 0.0.25 nominal Standalone',sha(text),sha('ltm'),sha('net')].join(' ');
function fixture(text=sample){
 const before=snapshot(text);
 return {before,after:before,checkpoint:sha(snapshot(adjusted.replace('$fixture','$prior'))),layouts:[layout,layout],
  output:[sha(text),sha(adjusted),sha(sample.replace('116736','115712').replace(protectedLine,'')),layout].join('\n')};
}
test('both paired observations preserve the full mismatch despite the structural match',()=>{
 const raw=readFileSync(new URL('rc91-ve-resize-trace.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(sha(raw),'6dd0c573a2ea815873f23f9f4fc866e7c8b82bfca9ee8ac0937c29fa1ee4ee66');
 const {observedAt,savedFilesMatched,firstRawMatched,bothStable,...report}=JSON.parse(raw);
 const diskRead=JSON.parse(readFileSync(new URL('rc91-ve-disk-readback.json',import.meta.url)));
 assert.equal(observedAt.length,2);
 assert.ok(diskRead.finished<Date.parse(observedAt[0])&&Date.parse(observedAt[0])<Date.parse(observedAt[1]));
 assert.equal(diskRead.checkpoint.comparison,'DRIFT');
 assert.deepEqual([savedFilesMatched,firstRawMatched,bothStable],[4,true,true]);
 assert.deepEqual(report,compareResize(fixture()));
 assert.equal(report.rawMatched,false);
 assert.equal(report.fullAfterDiskAdjustmentMatched,false);
 assert.equal(report.bothFieldsLayoutMatched,true);
});
test('resize observations are never admissible even with a full projected match',()=>{
 const x=fixture();
 for(const checkpoint of [x.checkpoint,sha(snapshot(adjusted)),sha(x.before)]){
  const trace=compareResize({...x,checkpoint});
  assert.equal(trace.bothFieldsLayoutMatched,true);
  assert.equal(trace.fullAfterDiskAdjustmentMatched,checkpoint===sha(snapshot(adjusted)));
  assert.equal(trace.rawMatched,checkpoint===sha(x.before));
  assert.equal(trace.sizeOnlyLayoutMatched,false);
  assert.equal(trace.status,'HOLD');
  for(const key of ['keyUsabilityVerified','rollbackVerified','reentryAuthorized','deploymentEnabled'])assert.equal(trace[key],false);
  assert.doesNotMatch(JSON.stringify(trace),/fixture|[a-f0-9]{64}/);
  assert.throws(()=>requireMatch({result:trace}));
 }
 for(const patch of [{layouts:[layout]},{layouts:[layout,sha('other')]},{layouts:[undefined,undefined]},
  {after:snapshot('other')},{output:x.output+'\n'},{output:x.output.replace(sha(sample),sha('other'))},
  {output:x.output.replace(sha(adjusted),sha(sample))},{checkpoint:undefined}])
  assert.throws(()=>compareResize({...x,...patch}),/incomplete/);
});
test('device comparison retains unrelated bytes and refuses unexpected protected fields',{skip:process.platform!=='linux'},()=>{
 assert.doesNotMatch(resizeScript(),/\b(modify|create|delete|load|save|submit|transaction|reboot)\b/);
 assert.equal(spawnSync('bash',['-n'],{input:resizeScript()}).status,0);
 const run=input=>spawnSync('python3',['-c',projection],{input,encoding:'utf8'});
 const onCopy=(program,input)=>spawnSync('python3',['-c',program],{input,encoding:'utf8'});
 const control=onCopy(restoredLayout,adjusted);
 assert.equal(control.status,0);
 assert.deepEqual(control.stdout.trim().split('\n'),[sha(adjusted),sha(adjusted),layout,layout]);
 const copy=onCopy(restoredAt114,adjusted);
 assert.equal(copy.status,0);
 const projected=copy.stdout.trim().split('\n');
 assert.equal(projected[1],sha(sample));
 assert.equal(projected[3],sha(sample.replace(protectedLine,'')));
 const other=onCopy(restoredAt114,adjusted.replace('$fixture','$changed')).stdout.trim().split('\n');
 assert.notEqual(other[1],projected[1]);
 assert.equal(other[3],projected[3]);
 for(const p of [restoredAt114,restoredLayout])assert.equal(onCopy(p,sample).status,1);
 const ok=run(sample);
 assert.equal(ok.status,0);
 assert.equal(ok.stdout,fixture().output+'\n');
 for(const changed of [sample.replace('nominal','none'),sample.replace('TEST','OTHER'),sample.replace('fixture {','other {')]){
  const result=run(changed);
  assert.equal(result.status,0);
  assert.equal(compareResize({...fixture(changed),output:result.stdout.trim()}).bothFieldsLayoutMatched,false);
 }
 for(const changed of [sample+disk,sample.replace(disk,''),sample.replace('40156','39132'),sample.replace('76360','76361'),
  sample.replace('    size','    size 116736\n    size'),sample.replace(protectedLine,''),sample.replace('$M$',''),
  sample.replace('sys file ssl-key','sys file other'),sample.replace(protectedLine,protectedLine.repeat(2)),
  sample+'sys software update-status {\n}\n',sample.trimEnd()]){
  const r=run(changed);
  assert.equal(r.status,1);
  assert.equal(r.stdout+r.stderr,'');
 }
});
