// Local synthetic protocol tests. Only the generated plan and its inventory
// helpers run. The transport, device reads, verify, merge and delete are stubs.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {existsSync,mkdtempSync,readFileSync,readdirSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {fps107,fpsPlanInventory} from '../lib/fps107-inventory.mjs';
import {carrier107Guest,file107Guest,fps107Guest} from '../lib/file107-guest.mjs';
import {pairedRows,pairedShell,pairedUndo} from '../lib/paired107.mjs';
import {builder} from './temporal-attended.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const win=process.platform==='win32';
const bash=win?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const prefix='sys global-settings {\n    hostname local.invalid\n}\n';
const suffix='ltm rule Common/other {\nwhen HTTP_REQUEST { return }\n}\n'+
 'security log profile "Common/Log all requests" { }\n';
const base=prefix+suffix;
const levels='sys provision ltm {\n    level nominal\n}\nsys provision fps {\n    level nominal\n}\nsys provision pem {\n    level none\n}\n';
const body=`    alert-path /Synthetic1/
    alert-token-header Synthetic1
    app-service none
    auto-transactions {
        strong-integrity {
            parameter Synthetic1
        }
    }
    config-location /Synthetic1/
    cookies {
        client-side Synthetic1
        components-state Synthetic1
        encryption-disabled Synthetic1
        fingerprint Synthetic1
        html-field-obfuscation Synthetic1
        malware-forensic Synthetic1
        malware-guid Synthetic1
        rules Synthetic1
        secure-alert Synthetic1
        secure-channel Synthetic1
        transaction-data Synthetic1
        user-inspection Synthetic1
        user-name Synthetic1
    }
    description qa
    fingerprint {
        location /Synthetic1.js
    }
    forensic {
        alert-path /Synthetic1/
        cloud-config-path /Synthetic1/
        exe-location /Synthetic1.js
        self-post-location /Synthetic1.js
        skip-path /Synthetic1/
    }
    javascript-location /Synthetic1/
    javascript-removal-location /Synthetic1.js
    malware {
        bait-location /Synthetic1.js
        flash-cookie-location /Synthetic1.js
        same-domain-scripts-validation-header Synthetic1
        self-bait-header Synthetic1
        source-integrity-location /Synthetic1/
    }
    phishing {
        alert-path /Synthetic1/
        css-attribute-name Synthetic1
        css-location /Synthetic1.js
        image-location /Synthetic1.js
    }
    referrer-info-header Synthetic1
    risk-engine-path /Synthetic1/
    suggested-username-header Synthetic1
`;
const local='security anti-fraud profile qa_fraud {\n'+body+'}\n';
const root=local.replace('qa_fraud','Common/qa_fraud');
const post=prefix+root+suffix;
// Substitute only in a private test string. The guest has no input that
// lets an operator change the measured namespace baseline.
const dataSafe='security anti-fraud profile Common/access-logonpage-protection-datasafe {\n'+
 Array.from({length:212},(_,i)=>'    synthetic '+i+'\n').join('')+'}\n';
const antifraud='security anti-fraud profile Common/antifraud {\n    description synthetic\n}\n';
const defaults=dataSafe+antifraud;
const measured='e2839eba62731765057e7ca8c8b362fda2c176314502fa7592c8217a508bf4e8';

const peers=hash(hash('ltm')+' '+hash('saved')+' none')+' '+hash('network');
const snapshot=data=>'17.5.1.6 0.0.25 nominal Standalone '+hash(data)+' '+peers;
const change='studio-file107-fps';
const {merge,undo}=fps107;
const rows=pairedRows([change]);
const peersDigest=hash(hash(base)+' '+hash(defaults));
const plan={format:2,change,undo,original:snapshot(base),changed:snapshot(post),untouched:peersDigest};
const make=await builder();

test('the fixed FPS file selects exactly one payload and inverse',()=>{
 const payload=Buffer.from(merge).toString('base64');
 assert.throws(()=>fps107Guest('fps'));
 assert.deepEqual(pairedUndo(rows),[undo]);
 assert.equal(pairedRows([merge]),null);
 assert.equal(pairedRows([change,change]),null);
 assert.throws(()=>pairedShell([{...rows[0],merge:merge.trim()}]));
 assert.ok(pairedShell(rows).includes(fpsPlanInventory()));
 assert.ok(pairedShell(rows).includes(fps107Guest()));
 assert.ok(!pairedShell(rows).includes(hash(defaults)));
 assert.deepEqual([...fps107Guest().matchAll(/^   payload=(\S+) ;;/gm)].map(m=>m[1]),[payload]);
 for(const guest of [file107Guest(),carrier107Guest('lsn'),carrier107Guest('napt')])
  assert.ok(!guest.includes(payload));
});

// Start at the typed plan arrays, after the live probe and transport.
// Redirect /var/tmp to a fresh, private test directory. Only this copy
// of the script recognizes the synthetic bytes for the two defaults.
function program(action){
 const guest=make(action,plan,rows);
 const parts=guest.split('\nformat=2\n');
 assert.equal(parts.length,2);
 assert.ok(parts[1].startsWith('interface_refs='));
 assert.ok(parts[1].includes(fpsPlanInventory()));
 assert.equal(parts[1].split(measured).length,2);
 assert.ok(!parts[1].includes(change));
 const synthetic=parts[1].replace(measured,hash(defaults))
  .replace('/usr/bin/python -E -S -B -c',(win?'python':'python3')+' -E -S -B -c');
 return 'format=2\n'+synthetic;
}
const record=(held)=>Buffer.from('STUDIO107 fps fps,ltm '+(held?'PRESENT':'ABSENT')+' COMPLETE\n').toString('base64');
const opening=held=>['INFO fixture '+peersDigest,record(held)];
const applied=['APPLIED '+plan.changed,record(true),'REVERSIBLE'];
const verified=['absent','verify'];
const creation=[...verified,'verify','apply','inverse'];
function run(cwd,action,commands,fault,status,events,output,retained){
 const fields={base,post,root,local,defaults,levels,merge,undo,fault,commands,
  before:plan.original,after:plan.changed,first:action==='rollback'?plan.changed:plan.original};
 const values=Object.entries(fields).map(([k,v])=>{
  assert.ok(!v.includes("'"));
  return k+"='"+v+"'";
 });
 const input=[...values,stub,program(action)+' <<< "$commands"',''].join('\n');
 const r=spawnSync(bash,['--noprofile','--norc'],{cwd,input,encoding:'utf8',windowsHide:true,timeout:60000,
  env:{...process.env,MSYS2_ARG_CONV_EXCL:'*'}});
 assert.ifError(r.error);
 const context=[action,fault,r.status,r.stdout,r.stderr].join(' ');
 assert.equal(r.status,status,context);
 assert.equal(r.stderr,'',context);
 assert.equal(r.stdout,output.map(line=>line+'\n').join(''),context);
 assert.equal(readFileSync(join(cwd,'events'),'utf8'),events.map(e=>e+'\n').join(''),context);
 assert.deepEqual(readdirSync(cwd).sort(),retained?['events','retained']:['events'],context);
}
function scenario(name,steps){
 test(name,{skip},()=>{
  const cwd=mkdtempSync(join(tmpdir(),'studio-fps107-'));
  try{steps((...args)=>run(cwd,...args))}
  finally{rmSync(cwd,{recursive:true,force:true})}
 });
}
scenario('FPS review closes with no write and cannot use APPLY to bypass deployment',step=>{
 step('review','CLOSE','',0,verified,[...opening(false),'READY','CLOSED'],false);
 step('review','APPLY','',94,verified,[...opening(false),'READY'],false);
});
scenario('FPS checks ownership, retains, blocks unsafe removal, and rolls back the exact post-image',step=>{
 step('deploy','APPLY\nRETAIN','',0,creation,[...opening(false),'READY',...applied,'RETAINED'],true);
 for(const fault of ['saved','local','namespace','root','levels'])
  step('rollback','RESTORE',fault,82,[],[],true);
 step('rollback','RESTORE','',0,['inverse','inverse','delete'],[...opening(true),'READY','RESTORED'],false);
 step('review','CLOSE','',0,verified,[...opening(false),'READY','CLOSED'],false);
});
scenario('a dropped channel after FPS apply restores the known post-image and removes temp files',step=>{
 step('deploy','APPLY','',93,[...creation,'inverse','delete'],[...opening(false),'READY',...applied],false);
});
scenario('a foreign payload, wrong undo, wrong missing-delete result or tampered file blocks FPS',step=>{
 for(const fault of ['payload','inverse','missing','tamper']){
  const events={payload:[],inverse:[],missing:['absent'],tamper:verified}[fault];
  step('deploy','APPLY\nRETAIN',fault,85,events,[...opening(false),'FORWARD'],false);
 }
 step('deploy','APPLY\nRETAIN','verify-again',88,[...verified,'verify'],[...opening(false),'READY'],false);
});

const stub=String.raw`
set -uo pipefail
mode=PTY
verb=
boot=fixture
: >events
digest(){ command sha256sum | cut -c1-64; }
scoped_ltm(){ printf ltm; }
sha256sum(){
 [[ "$*" == '/config/bigip.conf /config/bigip_base.conf' ]] || return 1
 if [[ $fault == saved ]];then printf drift;else printf saved;fi
}
mktemp(){ [[ "$*" == /var/tmp/studio.XXXXXXXX ]] && command mktemp ./studio.XXXXXXXX; }
snapshot(){ if [[ -e retained ]];then echo "$after";else echo "$before";fi; }
guard_submission(){
 if [[ $fault == payload ]];then forward=("$merge$merge");fi
 if [[ $fault == inverse ]];then reverse=('delete security anti-fraud profile all');fi
 [[ $(snapshot) == "$expected" ]]
}
wait_monitors(){ return 0; }
interactive_check(){
 [[ $# == 1 && $1 == "$undo" ]] || return 1
 if [[ -e retained ]];then
  echo inverse >>events
  echo CLEAN
 else
  echo absent >>events
  if [[ $fault == missing ]];then echo CLEAN;else echo 'REJECTED 01020036:3';fi
 fi
}
commit_plan(){
 [[ $# == 1 && $1 == "$undo" && -e retained ]] || return 1
 echo delete >>events
 rm -- retained && echo CLEAN
}
tmsh(){
 case "$*" in
  '-q show sys mcp-state') echo full-config-load-succeed ;;
  '-q list cm device one-line') echo 'cm device Common/device { }' ;;
  '-q list sys provision level'|'-q -c list sys provision level')
   printf '%s' "$levels"
   if [[ $fault == levels ]];then printf 'sys provision asm {\n    level nominal\n}\n';fi ;;
  '-q -c cd /;list security anti-fraud profile recursive')
   printf '%s' "$defaults"
   if [[ -e retained && $fault != namespace ]];then printf '%s' "$root";fi ;;
  '-q -c cd /Common; list security anti-fraud profile qa_fraud')
   [[ -e retained ]] || return 1
   if [[ $fault == local ]];then printf '%s' "$local" | sed '1,2s/Synthetic1/Synthetic2/'
   else printf '%s' "$local";fi ;;
  '-q -c cd /; list recursive')
   if [[ -e retained && $fault != root ]];then printf '%s' "$post";else printf '%s' "$base";fi ;;
  '-q -c cd /; list net vlan recursive; list net route-domain recursive; list net self recursive') printf network ;;
  '-q load sys config verify merge file '*)
   [[ $# == 8 && $8 == ./studio.* && ! -e retained ]] && cmp -s "$8" <(printf '%s' "$merge") || return 1
   echo verify >>events
   if [[ $fault == tamper ]];then printf change >>"$8";fi
   if [[ $fault == verify-again && $verb == APPLY ]];then return 1;fi
   echo "Validating configuration... $8" ;;
  '-q load sys config merge file '*)
   [[ $# == 7 && $7 == ./studio.* && ! -e retained ]] && cmp -s "$7" <(printf '%s' "$merge") || return 1
   echo apply >>events
   : >retained
   echo "Loading configuration... $7" ;;
  *) return 1 ;;
 esac
}
`;
