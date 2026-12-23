import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {resumeCases,checkpointCases} from './rc72-resume.mjs';
import {modelServices} from './rc63-services.mjs';
import {transactionEvidence} from './rc72-evidence.mjs';
import {generatedRecovery} from '../public/rollback-evidence.mjs';

test('Rust validates each interrupted cleanup order with the exact remaining commands',()=>{
 const base='sys global-settings { hostname lab.example.invalid }\n';
 for(const rows of [resumeCases(),checkpointCases()]){
  assert.equal(modelServices(base,rows),'REVIEW');
 }
});

test('the trusted comparison digest contract matches real Rust output including final newlines',t=>{
 const dir=mkdtempSync(join(tmpdir(),'parity-'));
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const base='ltm node /Common/n { address 192.0.2.2 connection-limit 10 }\n';
 writeFileSync(join(dir,'base'),base);
 const cmd='modify ltm node /Common/n connection-limit 11';
 const inverse='modify ltm node /Common/n connection-limit 10\n';
 for(const raw of [cmd,cmd+'\n',cmd+'\r\n']){
  const run=spawnSync('offline/bin/linux-x86_64/bigip-offline',
   ['transaction',join(dir,'base'),'-','--strict','--target','17.5.1.6'],{input:raw,encoding:'utf8',timeout:15000});
  assert.equal(run.status,0);
  const tx=JSON.parse(run.stdout);
  assert.equal(generatedRecovery(tx),true);
  assert.equal(tx.generated_rollback.script,inverse);
  const expected=transactionEvidence(base,raw,inverse).change_report.sha256;
  for(const key of Object.keys(expected))assert.equal(tx.change_report.sha256[key],expected[key],key);
 }
});
