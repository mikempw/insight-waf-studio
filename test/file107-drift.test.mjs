// Synthetic scoped-state checks. No file from the appliance is read. The
// pretend merge already passed exact ownership. Only sibling state changes.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {existsSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';

const hash=s=>createHash('sha256').update(s).digest('hex');
const read=f=>readFileSync(new URL('../'+f,import.meta.url),'utf8').replaceAll('\r\n','\n');
const guest=read('lib/paired107.sh');
const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const root=hash('original'),templates=hash('other templates');
const networkQuery="tmsh -q -c 'cd /; list net vlan recursive; list net route-domain recursive; list net self recursive' 2>/dev/null | digest";
const savedQuery='sha256sum /config/bigip.conf /config/bigip_base.conf | digest';
const combined='printf "%s %s %s" "$ltm" "$saved107" "$templates107" | digest';

test('file sibling guards use the same digest layout as the enrolled snapshot',()=>{
 for(const [src,expression] of [
  ['lib/plan-mcp.mjs',savedQuery],['lib/plan-mcp.mjs',combined],
  ['offline/src/probe.sh','scoped_ltm | digest'],['offline/src/probe.sh',networkQuery]
 ]){
  assert.ok(read(src).includes(expression));
  assert.ok(guest.includes(expression));
 }
});

for(const family of ['rule','template']){
 test(family+' cannot adopt a concurrent save, network or LTM edit as part of the changed snapshot',{skip},()=>{
  const scoped=family==='template'?templates:root;
  const ltm=hash([hash('ltm'),hash('saved'),family==='template'?templates:'none'].join(' '));
  const script=`
set +o pipefail
paired_kind=${family}
original='17.5.1.6 0.0.25 nominal Standalone ${root} ${ltm} ${hash('network')}'
untouched=${scoped}
paired_environment(){ return 0; }
retained_object(){ [[ "$fault" != retained ]]; }
owned(){ [[ "$fault" != ownership ]]; }
digest(){ command sha256sum | cut -c1-64; }
read_field(){
 if [[ "$fault" = "$1" ]];then printf changed;else printf %s "$1";fi
 [[ "$fault" != "$1-read" ]]
}
scoped_ltm(){ read_field ltm; }
sha256sum(){
 [[ $# = 2 && "$1" = /config/bigip.conf && "$2" = /config/bigip_base.conf ]] || return 1
 read_field saved
}
tmsh(){
 [[ $# = 3 && "$1" = -q && "$2" = -c &&
    "$3" = 'cd /; list net vlan recursive; list net route-domain recursive; list net self recursive' ]] || return 1
 read_field network
}
fault=none
observed=$(paired_other changed) && [[ "$observed" = "$untouched" ]] || exit 10
i=20
for fault in saved network ltm saved-read network-read ltm-read retained ownership;do
 if observed=$(paired_other changed) || [[ -n "$observed" ]];then exit "$i";fi
 ((i++))
done
fault=none
if [[ $paired_kind = template ]];then
 untouched=${hash('changed templates')}
 if paired_other changed;then exit 30;fi
fi
untouched=${scoped}
original+=' extra'
if paired_other changed;then exit 31;fi
exit 0
`;
  const result=spawnSync(bash,['--noprofile','--norc'],{input:guest+'\n'+script+'\n',encoding:'utf8',
   windowsHide:true,timeout:30000});
  assert.ifError(result.error);
  assert.equal(result.status,0,result.stderr);
  assert.equal(result.stdout+result.stderr,'');
 });
}
