import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';

const source=readFileSync(new URL('rc46-lab.sh',import.meta.url),'utf8').replaceAll('\r\n','\n');
const repair=source.slice(source.indexOf('reconcile_asm(){'),source.indexOf('cleanup(){'));
assert.ok(repair.startsWith('reconcile_asm(){'));
for(const [fault,expected] of [
 ['owned','create publish delete'],
 ['other',''],['unrelated',''],['still_active',''],['foreign_owner',''],
 ['publish_failed','create publish delete'],['drift_after','create publish delete']
]){
 test('ASM orphan scope / '+fault,()=>{
  const script='fault='+fault+'\n'+repair;
  const run=script+String.raw`
set -o pipefail
digest(){ sha256sum | awk '{print $1}'; }
first="17.5.1.6 0.0.25 nominal Standalone $(echo baseline | digest) ltm network"
objects=('ltm pool /Common/qa_pool' 'asm policy /Common/qa_waf')
if [ "$fault" = foreign_owner ]; then objects=('asm policy /Common/foreign'); fi
sleep(){ :; }
baseline(){ [ "$fault" != drift_after ]; }
tmsh(){
 case "$*" in
  '-q list asm policy') if [ "$fault" = still_active ]; then echo active; fi;;
  '-q -c cd /; list recursive')
    echo baseline
    if [ "$fault" = unrelated ]; then echo drift; fi
    if [ "$fault" = other ]; then name=qa_other;else name=qa_waf;fi
    echo "security bot-defense asm-profile Common/ASM_$name {"
    echo '    app-service none'
    echo '}';;
  '-q create asm policy /Common/qa_waf active blocking-mode enabled policy-builder disabled encoding utf-8') echo create;;
  '-q publish asm policy /Common/qa_waf') echo publish; [ "$fault" != publish_failed ];;
  '-q delete asm policy /Common/qa_waf') echo delete;;
  *) echo 'unexpected command' >&2;return 1;;
 esac
}
reconcile_asm
`;
  const cmd=process.platform==='win32'?['wsl.exe','--exec','/bin/bash']:['/bin/bash'];
  const r=spawnSync(cmd[0],[...cmd.slice(1),'--noprofile','--norc','-s'],{input:run,encoding:'utf8',timeout:15000});
  assert.ifError(r.error);
  assert.equal(r.stderr,'');
  assert.equal(r.status,fault==='owned'?0:1);
  assert.equal(r.stdout.trim().split(/\s+/).join(' '),expected);
 });
}
