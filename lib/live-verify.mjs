import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {spawnSync} from 'node:child_process';
export const hash=s=>createHash('sha256').update(s).digest('hex');
// Buffer's permissive decoder ignores invalid characters. Device listings
// must be byte-for-byte canonical before they can participate in a receipt.
export function decodeInventory(line,allowEmpty=false){
 if(typeof line!=='string'||(!line&&!allowEmpty))throw Error('INVENTORY');
 const bytes=Buffer.from(line,'base64'),text=bytes.toString('utf8');
 if(bytes.toString('base64')!==line||text.includes('\0')||!Buffer.from(text).equals(bytes))throw Error('INVENTORY');
 return text;
}
const read=name=>readFileSync(new URL('../'+name,import.meta.url),'utf8').replaceAll('\r\n','\n');
const ctx={atob,TextDecoder,TextEncoder,postMessage:r=>ctx.tx=structuredClone(r)};
runInNewContext(read('public/offline-worker.js'),ctx);
async function inspect(base,change,rollback){
 ctx.tx=null;
 const target='17.5.1.6';
 await ctx.onmessage({data:{mode:rollback?8:7,base,change,network:'',strict:true,
  target:rollback?target+'\n'+rollback:target}});
 const tx=ctx.tx;
 assert.ok(tx.strict&&!tx.error&&!tx.applied&&!tx.native_verified);
 assert.equal(tx.change_report.sha256.proposal,hash(change));
 assert.equal(tx.change_report.sha256.baseline,hash(base));
 if(rollback)assert.equal(tx.change_report.sha256.rollback,hash(rollback));
 return tx;
}

import {isDeepStrictEqual as same} from 'node:util';
import {fileURLToPath} from 'node:url';
import {priorityDigests} from './pool-priority-adapter.mjs';
const check=x=>{if(!x)throw Error('Strict priority validation failed')};
export const change='modify ltm pool /Common/qa_origin members modify { /Common/qa_backend_b:8443 { priority-group 15 } }';
export const undo=change.replace('group 15','group 5');
check(hash(change)===priorityDigests.proposal&&hash(undo)===priorityDigests.inverse);
export function submitProgram(){
 const stage=read('offline/src/interactive.sh');
 const validate=stage.indexOf("    send_line 'submit cli transaction validate-only'");
 check(validate>0);
 const begin=stage.indexOf("    send_line 'delete cli transaction'",validate);
 const end=stage.indexOf('  read_prompt && [[ "$prompt" = "$normal" ]]',begin);
 check(begin>validate&&end>begin);
 const submit=stage.slice(0,begin)
  .replace('interactive_check() (','commit_priority() (\n  (( $# == 1 )) || exit 1')
  .replace('coproc LAB { /bin/script','coproc LAB { timeout -k 2 35 /bin/script')
  .replace('stty cols 2048; tmsh -q','stty cols 2048; timeout --foreground -k 1 30 tmsh -q')+
  "    guard_submission && send_line 'submit cli transaction' || exit 1\n  fi\n"+stage.slice(end);
 check(submit.includes('commit_priority()')&&submit.includes('timeout --foreground')&&submit.includes('timeout -k 2 35'));
 return submit;
}
export async function strictPair(base){
 const verify=async rollback=>{
  const wasm=await inspect(base,change,rollback);
  const r=spawnSync(fileURLToPath(new URL('../offline/bin/linux-x86_64/bigip-offline',import.meta.url)),['review','-'],{env:{},timeout:10000,
   input:JSON.stringify({operation:'verify',mode:'transaction',base,change,rollback,target:'17.5.1.6',strict:true})});
  check(!r.error&&r.status===({PASS:0,FAIL:1})[wasm.status]&&same(JSON.parse(r.stdout),wasm));
  return wasm;
 };
 const forward=await verify();
 check(forward.status==='PASS'&&forward.rollback_gate.verified===true&&
  forward.generated_rollback.script===undo+'\n'&&forward.change_report.decision==='REVIEW'&&
  forward.change_report.coverage_gaps===0&&forward.change_report.finding_count===0&&
  same(forward.change_report.factors.map(f=>f.code),['PRIORITY_EDIT']));
 const exact=await verify(undo),bad=await verify(undo.replace('group 5','group 10'));
 check(exact.status==='PASS'&&exact.manual_rollback.matches_baseline&&bad.status==='FAIL'&&!bad.rollback_gate.verified);
 return {rust:'PASS',wasm:'PASS',wrongInverse:'FAIL',decision:'REVIEW',reason:'PRIORITY_EDIT'};
}
