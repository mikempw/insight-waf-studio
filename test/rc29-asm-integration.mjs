// Linux / WSL. Build the pinned Rust example before running this suite.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {join} from 'node:path';
import {stages,rollback,declaration,labRecovery} from './rc29-asm-lab.mjs';
const binary=join(process.env.CARGO_TARGET_DIR || 'offline/target','release/examples/asm_lab_recovery');
function verify(table,forward=stages){
 const input=JSON.stringify([JSON.stringify([forward,rollback,declaration]),table]);
 const out=spawnSync(binary,[],{input,encoding:'utf8',timeout:5000});
 assert.ifError(out.error);
 return out.status===0&&out.stdout.trim()==='EMPTY_BASELINE_RECOVERY_ONLY';
}
test('the independent ASM oracle checks draft publication and consumer-first recovery',()=>{
 const table=labRecovery();
 assert.ok(verify(table));
 assert.ok(!verify(table.slice(1)));
 assert.ok(!verify(table,stages.map(s=>s.replace('enabled','disabled'))));
 const reversed=labRecovery();
 reversed[12].reverse();
 assert.ok(!verify(reversed));
 const wrong=labRecovery();
 wrong[3]=wrong[4];
 assert.ok(!verify(wrong));
});
