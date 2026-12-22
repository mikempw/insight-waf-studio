import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';

const runner=readFileSync(new URL('./rc46-lab.sh',import.meta.url),'utf8').replaceAll('\r\n','\n');
const text='ltm node /Common/qa_a { address 192.0.2.81 }\nltm pool /Common/qa_pool { }\n';
const hash=createHash('sha256').update(text).digest('hex');
const body=Buffer.from(text).toString('base64');

// A function shadows tmsh for every subshell. Persist stub state across
// command substitutions and retain fd 3 even when cleanup silences stderr.
const stub=String.raw`
set -o pipefail
umask 077
expected=ltm
exec 3>&2
work=$(mktemp -d) || exit 100
(
 cd "$work" || exit 101
 digest(){ sha256sum | awk '{print $1}'; }
 listing(){
   echo baseline
   if [ -f active ]; then echo changed; fi
   if [ "$fault" = before ] && [ -f verified ]; then echo drift; fi
   if [ "$fault" = after ] && [ -f removed ]; then echo drift; fi
 }
 snapshot(){ echo "17.5.1.6 0.0.25 nominal Standalone $(listing | digest) ltm network"; }
 tmsh(){
   case "$*" in
     '-q list sys provision level') printf 'sys provision ltm {\n level nominal\n}\n';;
     '-q -c cd /;list net vlan recursive;'*) return 0;;
     '-q -c cd /; list recursive') listing;;
     '-q load sys config verify merge file '*)
       echo verify >&3
       touch verified
       case "$fault" in
         verify) return 1;;
         warning) echo 'Warning: ambiguous merge';;
       esac;;
     '-q load sys config merge file '*)
       echo apply >&3
       touch active;;
     '-q -c list ltm pool /Common/qa_pool; list ltm node /Common/qa_a; '*)
       echo inspect >&3
       [ -f active ] || return 1
       echo 'ltm pool /Common/qa_pool { description qa_a }'
       if [ "$fault" != missing ]; then echo 'ltm node /Common/qa_a { address 192.0.2.81 }'; fi;;
     '-q -c delete ltm pool /Common/qa_pool; delete ltm node /Common/qa_a; '*)
       echo cleanup >&3
       [ "$fault" != cleanup ] || return 1
       rm -f active
       touch removed;;
     *) echo "UNEXPECTED $*" >&3; return 1;;
   esac
 }
`;
const bash=['--noprofile','--norc','-s'];
const [exe,args]=process.platform==='win32'?['wsl.exe',['--exec','/bin/bash',...bash]]:['/bin/bash',bash];
const normal='verify apply inspect cleanup';
for(const [fault,status,output,trace] of [
 ['hash',81,'RECOVERED',''],
 ['verify',82,'RECOVERED','verify'],
 ['warning',83,'RECOVERED','verify'],
 ['before',84,'DRIFT','verify'],
 ['missing',87,'RECOVERED',normal],
 ['cleanup',88,'CLEANUP_FAILED 1\nDRIFT',normal+' cleanup'],
 ['after',89,'DRIFT',normal],
 ['none',0,'RESTORED',normal]
]){
 test('offline VE runner stub / '+fault,()=>{
  const input=stub+'\nfault='+fault+'\n'+runner+'\nexercise 1 '+(fault==='hash'?'0'.repeat(64):hash)+' '+body+
   " 'ltm pool /Common/qa_pool' 'ltm node /Common/qa_a' </dev/null\n"+`
 [ "$(snapshot)" = "$first" ] || exit 90
)
rc=$?
rm -f -- "$work/active" "$work/verified" "$work/removed"
rmdir "$work" || exit 102
# WSL treats exit 87 as a Windows launcher error. Send status in-band.
echo "STATUS $rc"
`;
  const r=spawnSync(exe,args,{input,encoding:'utf8',timeout:20000});
  assert.ifError(r.error);
  assert.equal(r.status,0,r.stderr+' '+r.stdout);
  assert.equal(r.stderr.trim().split(/\s+/).join(' '),trace);
  assert.equal(r.stdout.trim().replaceAll('\r\n','\n'),output+' 1\nSTATUS '+status);
 });
}
