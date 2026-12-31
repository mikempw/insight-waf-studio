// Local-only guest tests. Replace every tmsh read and write with canned data.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {existsSync,readFileSync,mkdtempSync,readdirSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {carrier107Guest,file107Guest} from '../lib/file107-guest.mjs';
import {pairedRows,pairedShell,pairedState,pairedUndo} from '../lib/paired107.mjs';
import {cgnat107,cgnatInventory} from '../lib/cgnat107-inventory.mjs';
import {file107Entries} from '../public/file-scope107.mjs';

const win=process.platform==='win32';
const bash=win?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const paired=readFileSync(new URL('../lib/paired107.sh',import.meta.url),'utf8').replaceAll('\r\n','\n');
const hash=s=>createHash('sha256').update(s).digest('hex');
const root='sys global-settings {\n    hostname example.invalid\n}\n';
const provision=id=>'sys provision '+id+' {\n    level nominal\n}\n';
const profile=provision('ltm')+provision('cgnat');
const peers=hash(hash('ltm')+' '+hash('saved')+' none')+' '+hash('network');
const runtime='17.5.1.6 0.0.25 nominal Standalone '+hash(root)+' '+peers;
const other=family=>family==='lsn'?'napt':'lsn';

test('CGNAT file selection cannot extend existing file guest payloads',()=>{
 for(const family of ['rule','template','cgnat','lsn ','NAPT','toString',undefined,['lsn']])
  assert.throws(()=>carrier107Guest(family));
 assert.throws(()=>carrier107Guest('lsn',{}));
 for(const family of ['lsn','napt']){
  const {merge}=cgnat107(family);
  const payload=Buffer.from(merge).toString('base64');
  assert.ok(!file107Guest().includes(payload));
  const script=carrier107Guest(family);
  assert.deepEqual([...script.matchAll(/^   payload=(\S+) ;;/gm)].map(m=>m[1]),[payload]);
  assert.ok(script.includes('wanted='+hash(merge)));
 }
});

for(const family of ['lsn','napt']){
 const {merge,key,undo}=cgnat107(family);
 const id='studio-file107-'+family;
 const rows=pairedRows([id]);
 const shell=pairedShell(rows);
 test(family+' maps only its exact CGNAT profile, declaration and inverse',()=>{
  assert.ok(file107Entries.some(entry=>entry.id===id));
  assert.equal(pairedRows([merge]),null);
  assert.equal(pairedRows([id,'studio-file107-'+other(family)]),null);
  assert.equal(rows.length,1);
  assert.equal(rows[0].merge,merge);
  assert.equal(rows[0].key,key);
  assert.equal(rows[0].id,family);
  assert.deepEqual(pairedUndo(rows),[undo]);
  assert.ok(shell.includes(cgnatInventory(family))&&shell.includes(carrier107Guest(family)));
  assert.throws(()=>pairedShell([{...rows[0],merge:cgnat107(other(family)).merge}]));
  for(const held of [true,false]){
   const line='STUDIO107 '+family+' cgnat,ltm '+(held?'PRESENT':'ABSENT')+' COMPLETE\n';
   assert.equal(pairedState(rows,line,held),true);
   assert.throws(()=>pairedState(rows,line,!held));
   for(const invalid of ['apm,ltm','asm,ltm','ltm','ltm,cgnat','apm,asm,ltm','cgnat,ltm,pem'])
    assert.throws(()=>pairedState(rows,line.replace('cgnat,ltm',invalid),held));
  }
 });

 test(family+' synthetic CGNAT provisioning, namespace, inverse and exact merge controls',{skip},()=>{
  const contents=(family==='napt'?'    client-connection-limit 100\n    translation-port-range 4000-5000\n':'')+
   '    egress-interfaces-disabled\n    members {\n        192.0.2.0/28\n    }\n';
  const listing='ltm lsn-pool qa_lsn {\n'+contents+'}\n';
  const env={...process.env,MSYS2_ARG_CONV_EXCL:'*',profile,root,original:runtime,body:merge,opposite:cgnat107(other(family)).merge,
   listing,namespace:listing.replace('qa_lsn','Common/qa_lsn'),other:other(family),extra:provision('asm'),asm:provision('asm')+provision('ltm')};
  const cwd=mkdtempSync(join(tmpdir(),'studio-carrier107-'));
  try{
   const input=['set -o pipefail',shell.replace('/usr/bin/python -E -S -B -c',(win?'python':'python3')+' -E -S -B -c'),paired,stub].join('\n');
   const r=spawnSync(bash,['--noprofile','--norc'],{cwd,input:input+'\n',encoding:'utf8',env,windowsHide:true,timeout:60000});
   assert.ifError(r.error);
   assert.equal(r.status,0,'guest stage '+r.status+' '+r.stderr);
   assert.equal(r.stdout+r.stderr,'');
   assert.equal(readFileSync(join(cwd,'events'),'utf8'),'verify\nverify\napply\n');
   assert.deepEqual(readdirSync(cwd),['events']);
  }finally{rmSync(cwd,{recursive:true,force:true})}
 });
}

const stub=String.raw`
set -u
digest(){ command sha256sum | cut -c1-64; }
scoped_ltm(){ printf ltm; }
sha256sum(){ [[ "$*" == '/config/bigip.conf /config/bigip_base.conf' ]] && printf '%s' "$saved"; }
mktemp(){ [[ "$*" == /var/tmp/studio.XXXXXXXX ]] && command mktemp ./studio.XXXXXXXX; }
interactive_check(){ [[ $# == 1 && "$1" == 'delete ltm lsn-pool /Common/qa_lsn' ]] && echo "$missing"; }
tmsh(){
 case "$*" in
  '-q show sys mcp-state') echo full-config-load-succeed ;;
  '-q list cm device one-line') echo 'cm device Common/device { }' ;;
  '-q list sys provision level'|'-q -c list sys provision level') printf '%s' "$levels" ;;
  '-q -c cd /; list ltm lsn-pool recursive') printf '%s' "$pool_view" ;;
  '-q -c cd /Common; list ltm lsn-pool qa_lsn') printf '%s' "$listing" ;;
  '-q -c cd /Common; list ltm lsn-pool qa_lsn mode') printf 'ltm lsn-pool qa_lsn {\n    mode napt\n}\n' ;;
  '-q -c cd /; list recursive') printf '%s' "$root_view" ;;
  '-q -c cd /; list net vlan recursive; list net route-domain recursive; list net self recursive') printf network ;;
  '-q load sys config verify merge file '*)
   cmp -s "$8" <(printf '%s' "$body") || return 1
   echo verify >>events
   echo "Validating configuration... $8" ;;
  '-q load sys config merge file '*)
   cmp -s "$7" <(printf '%s' "$body") || return 1
   echo apply >>events
   echo "Loading configuration... $7" ;;
  *) return 1 ;;
 esac
}
phase=original
action=deploy
expected=$original
first=$original
missing='REJECTED 01020036:3'
saved=saved
levels=$profile
root_view=$root
pool_view=
forward=("$body")
reverse=("delete $object")
[[ $(paired_inventory) == "STUDIO107 $paired_kind cgnat,ltm ABSENT COMPLETE" ]] || exit 10
for levels in "$asm" "$profile$extra" "$profile$profile" "";do
 if paired_inventory >/dev/null;then exit 11;fi
done
levels=$profile
untouched=$(paired_other original) || exit 12
guard_submission(){ [[ "$levels" == "$profile" ]]; }
check_scoped_phase(){
 local observed
 observed=$(paired_other "$1") && [[ "$observed" == "$untouched" ]]
}
forward=("$opposite")
if file107_preflight;then exit 13;fi
forward=("$body")
if (paired_kind=$other;file107_preflight);then exit 14;fi
if (reverse=('delete ltm lsn-pool all');file107_preflight);then exit 15;fi
if (missing=CLEAN;file107_preflight);then exit 16;fi
if (pool_view=$namespace;file107_preflight);then exit 17;fi
if (levels="$profile$extra";file107_preflight);then exit 18;fi
file107_preflight || exit 19
verb=APPLY
if (levels="$profile$extra";file107_apply);then exit 20;fi
if (forward=("$opposite");file107_apply);then exit 21;fi
file107_apply || exit 22
if file107_apply;then exit 23;fi
phase=changed
root_view="$root$namespace"
pool_view=$namespace
[[ $(paired_inventory) == "STUDIO107 $paired_kind cgnat,ltm PRESENT COMPLETE" ]] || exit 24
check_scoped_phase changed || exit 25
if (saved=drift; check_scoped_phase changed);then exit 26;fi
if (root_view=$root; check_scoped_phase changed);then exit 27;fi
if (pool_view=; check_scoped_phase changed);then exit 28;fi
phase=original
root_view=$root
pool_view=
check_scoped_phase original || exit 29
exit 0
`;
