// Fixed, read-only counterpart for namespace holds. Reuse the recorded
// verify-merge identity but never apply an object that we cannot inspect.
import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import {fixtures} from './rc46-lab.mjs';

export async function visibility(args){
 const rows=await fixtures();
 const indexes=[0,1,2,319,406,407,408,409,410,411,412,413,414,415,417,419];
 const probe=readFileSync(new URL('../offline/src/probe.sh',import.meta.url),'utf8').replaceAll('\r\n','\n');
 let input=probe+`
unset LC_ALL
first=$(snapshot) || exit 70
[[ "$first" == '17.5.1.6 0.0.25 nominal Standalone '* ]] || exit 71
levels=$(tmsh -q list sys provision level | awk '$1=="sys"{m=$3} $1=="level"&&$2!="none"{print m}' | sort | paste -sd,) || exit 72
[ "$levels" = asm,ltm ] || exit 73
`;
 const results=[];
 for(const i of indexes){
  const {modules,undo,id}=rows[i];
  assert.equal(modules,'asm,ltm');
  const kind=undo.map(cmd=>cmd.slice(7,cmd.lastIndexOf(' '))).find(k=>!['ltm pool','ltm virtual','ltm node'].includes(k));
  assert.match(kind,/^[a-z -]+$/);
  input+=`msg=$(tmsh -q -c 'list ${kind}' </dev/null 2>&1) && exit 74
[[ "$msg" == 'Syntax Error:'*'unexpected argument'* ]] || exit 75
echo HIDDEN_${i}
`;
  results.push([id,kind]);
 }
 input+='[ "$(snapshot)" = "$first" ] || exit 76\n';
 const r=spawnSync('/usr/bin/ssh',[...args,'bash -s'],{input,encoding:'utf8',timeout:90000,maxBuffer:4096,stdio:['pipe','pipe','inherit']});
 assert.equal(r.status,0);
 assert.deepEqual(r.stdout.trim().split('\n'),indexes.map(i=>'HIDDEN_'+i));
 return {result:'OBSERVED',rows:results};
}
