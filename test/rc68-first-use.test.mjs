import assert from 'node:assert/strict';
import test from 'node:test';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {checkExistingEntry} from '../lib/first-use-checkpoint.mjs';

const control='sys global-settings { hostname retained.example.invalid }\n';
const changes={
 analytics:'analytics global-settings { offbox-protocol tcp offbox-tcp-addresses { 192.0.2.18 } offbox-tcp-port 514 }',
 sslo:'sys provision sslo { level nominal }'
};
const prior={
 analytics:'analytics global-settings { offbox-protocol tcp offbox-tcp-addresses { 192.0.2.19 } offbox-tcp-port 515 }',
 sslo:'sys provision sslo { level none }'
};
const inputs=(kind,base=control+prior[kind])=>({kind,base,before:base,after:control+changes[kind],restored:base});
async function verify(input,reason){
 const result=await checkExistingEntry(input);
 assert.equal(result.reason,reason);
 assert.equal(result.decision,'BLOCK');
 assert.equal(result.nativeVerified,false);
 assert.equal(result.rollbackVerified,false);
 assert.equal(result.deploymentEnabled,false);
 assert.ok(result.remediation.length>40);
 assert.doesNotMatch(JSON.stringify(result),/retained\.example|192\.0\.2\.|modify |delete |create /);
}
for(const kind of ['analytics','sslo']){
 test(kind+' absent, empty, changed and redundant declarations remain distinguishable',async()=>{
  await verify(inputs(kind,control),'ABSENT_ENTRY');
  await verify(inputs(kind,control+prior[kind].split(' {')[0]+' { }'),'CHECKPOINT_ONLY');
  await verify(inputs(kind),'CHECKPOINT_ONLY');
  await verify(inputs(kind,control+changes[kind]),'NO_CHANGE');
  const duplicate=inputs(kind,control+prior[kind]+'\n'+prior[kind]);
  assert.ok(['AMBIGUOUS_INPUT','UNCONFIRMED'].includes((await checkExistingEntry(duplicate)).reason));
 });
 test(kind+' stops on stale baseline, partial change and drift after restoration',async()=>{
  const trial=inputs(kind);
  await verify({...trial,before:trial.base+'\n'},'BASELINE_DRIFT');
  await verify({...trial,after:trial.base},'POST_CHANGE_DRIFT');
  await verify({...trial,after:trial.after.replace('retained','changed')},'POST_CHANGE_DRIFT');
  await verify({...trial,restored:trial.after},'RESTORE_DRIFT');
  await verify({...trial,restored:trial.base+'\n'},'RESTORE_DRIFT');
  await verify({...trial,restored:control},'RESTORE_DRIFT');
  await verify({...trial,before:''},'INVALID_INPUT');
 });
}

test('file diagnostic rejects wrong transport data, missing files and unsupported cases without echoing them',t=>{
 const dir=mkdtempSync(join(tmpdir(),'checkpoint-'));
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const script=fileURLToPath(new URL('../lib/first-use-checkpoint.mjs',import.meta.url));
 const trial=inputs('analytics');
 const files=['base','before','after','restored'].map(key=>{
  const file=join(dir,key);
  writeFileSync(file,trial[key]);
  return file;
 });
 function run(kind,status,reason){
  const proc=spawnSync(process.execPath,[script,kind,...files],{encoding:'utf8',timeout:15000});
  assert.equal(proc.status,status);
  assert.equal(proc.stderr,'');
  assert.doesNotMatch(proc.stdout,/checkpoint-|retained\.example|192\.0\.2/);
  assert.equal(JSON.parse(proc.stdout).reason,reason);
 }
 run('analytics',2,'CHECKPOINT_ONLY');
 run('unknown',1,'INVALID_INPUT');
 writeFileSync(files[0],Buffer.from([255]));
 run('analytics',1,'INVALID_INPUT');
 rmSync(files[0]);
 run('analytics',1,'INVALID_INPUT');
});
