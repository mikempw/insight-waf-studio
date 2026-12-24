import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {tmshDraft} from '../public/rc91-tmsh.mjs';
import {checkProtocolReceipt,confirmProtocol,protocolScript,protocolVectors} from './rc91-protocol-trial.mjs';

const fixture='17.5.1.6 0.0.25 nominal Standalone '+['a','b','c'].map(c=>c.repeat(64)).join(' ');
const linux={skip:process.platform!=='linux'};
const vectors=protocolVectors(),script=protocolScript();
const digest=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');

test('24 fixed protocol and pool batches use validate-only and discard',()=>{
 assert.equal(vectors.length,24);
 assert.equal(script.match(/^trial /gm).length,24);
 assert.throws(()=>protocolVectors('custom'));
 assert.throws(()=>protocolScript('commit'));
 assert.deepEqual(script.match(/submit cli transaction[^']*/g),['submit cli transaction validate-only']);
 assert.ok(script.includes("send_line 'delete cli transaction'"));
 assert.doesNotMatch(script,/save sys|load sys|commit cli/);
 for(const {id,commands} of vectors){
  assert.ok(tmshDraft(commands.join('\n')));
  assert.ok(script.includes('\ntrial '+id+" '"+commands.join("' '")+"'\n"));
  assert.equal(commands.length,id.startsWith('member-')?2:3);
  assert.ok(commands.every(c=>/^create ltm (node|pool|virtual) \/Common\/qa_/.test(c)));
 }
 const last=id=>vectors.find(v=>v.id===id).commands.at(-1);
 assert.equal(last('tcp').replace('ip-protocol tcp','ip-protocol udp'),last('udp-tcp'));
 assert.equal(last('udp').replace('ip-protocol udp','ip-protocol tcp'),last('tcp-udp'));
 for(const suffix of ['','-client','-server','-http']){
  assert.equal(last('tcp'+suffix).replace('ip-protocol tcp','ip-protocol udp').replace('/Common/tcp ','/Common/udp '),
   last('udp'+suffix));
 }
 assert.equal(last('tcp-client').replace('clientside','serverside'),last('tcp-reversed-client'));
 assert.equal(last('tcp-server').replace('serverside','clientside'),last('tcp-reversed-server'));
 assert.equal(last('member-consistent').replace('101','102'),last('member-conflict'));
 assert.equal(last('member-consistent').replace('backend_a','backend_b'),last('member-duplicate'));
 const copy=protocolVectors();
 copy[0].commands[0]='unexpected';
 assert.deepEqual(protocolVectors(),vectors);
});

const output=['PTY '+fixture,...vectors.map(({id})=>'DISCARDED '+id),'UNCHANGED',''];
const parse=lines=>confirmProtocol(lines.join('\n'),fixture);
test('trial receipt requires all rows in order, final state check and only bounded diagnostics',()=>{
 const id=vectors[1].id;
 const mixed=output.with(2,'REJECTED '+id+' 0102003A:3').with(3,'INCONCLUSIVE '+vectors[2].id);
 assert.deepEqual(parse(mixed).slice(0,3),[[vectors[0].id,'ACCEPTED',null],
  [id,'MCPD_REJECTED','0102003a:3'],[vectors[2].id,'INCONCLUSIVE',null]]);
 for(const bad of [output.slice(1),output.slice(0,-1),output.with(2,output[3]),
  output.with(0,'PTY changed'),output.with(-2,'CHANGED'),output.concat(''),
  output.with(2,'REJECTED '+id+' 01020036:3: raw message'),
  output.with(2,'REJECTED '+id+' 01020036:4'),output.with(2,'REJECTED '+id+' abcdef00:3')])
  assert.throws(()=>parse(bad));
});

test('a paired observation never releases an incident or verifies rollback',()=>{
 const reports=[parse(output),parse(output)];
 const valid={result:'OBSERVED',purpose:'protocol-discard',status:'HOLD',version:'17.5.1.6',build:'0.0.25',
  vectorDigest:digest(vectors),perProfile:24,validationOnly:true,unchanged:true,quarantines:2,
  rollbackVerified:false,serviceRecoveryVerified:false,historicalRecoveryVerified:false,exclusiveWriterProven:false,
  reentryAuthorized:false,deploymentEnabled:false,profiles:['asm,ltm','apm,ltm'],started:1,finished:2,evidence:'f'.repeat(64),reports};
 assert.equal(checkProtocolReceipt(valid),valid);
 for(const edit of [x=>x.reports[1].pop(),x=>x.reports[0].reverse(),x=>x.profiles.reverse(),
  x=>x.reports[1][0][2]='raw',x=>x.reports[1][0][1]='DEPLOYED',x=>x.rollbackVerified=true,
  x=>x.vectorDigest='e'.repeat(64),x=>x.unchanged=false,x=>x.deploymentEnabled=true,x=>x.finished=1,x=>x.extra=1]){
  const altered=structuredClone(valid);edit(altered);
  assert.throws(()=>checkProtocolReceipt(altered));
 }
});

const shell=(code,env={})=>spawnSync('/bin/bash',['-c',code],{encoding:'utf8',timeout:5000,env});
test('synthetic PTY discards after success, diagnostic and unknown response without printing prompts',linux,()=>{
 assert.equal(spawnSync('/bin/bash',['-n'],{input:script}).status,0);
 const interactive=script.slice(script.indexOf('interactive_check()'),script.indexOf('# This diagnostic'))
   .replace(/coproc LAB \{ [^\n]+/, 'coproc LAB { fake; }');
 assert.doesNotMatch(interactive,/\/bin\/script|tmsh -q/);
 const simulated=`
sleep(){ :; }
fake(){
 local p='user@(ve)(cfg-sync Standalone)(Active)(/Common)(tmos)' cmd reply
 printf '%s# ' "$p"
 while IFS= read -r cmd; do
  printf '%s\\r\\n' "$cmd"
  case "$cmd" in
   "create cli transaction") printf '[batch mode]%s# ' "$p";;
   "create ltm node sample")
    [[ "$FAULT" != lost ]] || { printf 'error%s# ' "$p"; continue; }
    [[ "$FAULT" != first && "$FAULT" != empty ]] || { printf 'unrecognized[batch mode]%s# ' "$p"; continue; }
    printf 'Command added to the current transaction\\r\\n[batch mode]%s# ' "$p";;
   "create ltm pool sample")
    if [[ "$FAULT" = second || "$FAULT" = nocheck ]]; then
     printf '01020036:3: stage only[batch mode]%s# ' "$p"
    else printf 'Command added to the current transaction\\r\\n[batch mode]%s# ' "$p"; fi;;
   "create ltm virtual sample")
    [[ -z "$FAULT" || "$FAULT" = discard ]] || return 1
    printf 'Command added to the current transaction\\r\\n[batch mode]%s# ' "$p";;
   "submit cli transaction validate-only")
    [[ -z "$FAULT" || "$FAULT" = discard ]] || return 1
    printf '%s[batch mode]%s# ' "$MESSAGE" "$p";;
   "delete cli transaction")
    [[ "$FAULT" != discard ]] || return 1
    [[ "$FAULT" != empty && "$FAULT" != nocheck ]] || { printf '%s# ' "$p"; continue; }
    printf 'Batch mode transaction is not empty, it will be lost, delete it? (y/n) '
    IFS= read -r -N 1 reply && [[ "$reply" = y ]] || return 1
    printf 'y\\r\\n%s# ' "$p";;
   quit) return 0;;
   *) return 1;;
  esac
 done
}
`+interactive+"\ninteractive_check 'create ltm node sample' 'create ltm pool sample' 'create ltm virtual sample'";
 for(const [MESSAGE,expected] of [['','CLEAN'],['01020036:3: hidden text\\r\\n','REJECTED 01020036:3'],
  ['Validation failed: 01020036:3: hidden','REJECTED 01020036:3'],
  ['first 01020037:4: warning 01020036:3: mixed','INCONCLUSIVE'],
  ['01020036:3: ','INCONCLUSIVE'],
  ['Warning: message 01020036:3: hidden','INCONCLUSIVE'],
  ['001020036:3: malformed','INCONCLUSIVE'],
  ['01020036:4: hidden warning','INCONCLUSIVE'],['unexpected','INCONCLUSIVE'],
  ['01020036:3: multiple 01020037:3: diagnostics','INCONCLUSIVE']]){
  const r=shell(simulated,{MESSAGE});
  assert.equal(r.status,0,r.stdout+r.stderr);
  assert.equal(r.stdout,expected+'\n');
  assert.equal(r.stderr,'');
 }
 for(const FAULT of ['first','empty','second']){
  const r=shell(simulated,{FAULT});
  assert.equal(r.status,0,r.stderr);
  assert.equal(r.stdout,'INCONCLUSIVE\n');
 }
 for(const FAULT of ['lost','nocheck']){
  const r=shell(simulated,{FAULT});
  assert.notEqual(r.status,0);
  assert.doesNotMatch(r.stdout,/CLEAN|REJECTED|INCONCLUSIVE/);
 }
 const fail=shell(simulated,{MESSAGE:'01020036:3: hidden',FAULT:'discard'});
 assert.notEqual(fail.status,0);
 assert.doesNotMatch(fail.stdout,/CLEAN|REJECTED|hidden/);
});

test('fixture collision or state drift prevents a complete synthetic receipt',linux,()=>{
 const body=script.slice(script.indexOf('set -eo pipefail\nunset LC_ALL'));
 assert.ok(body.startsWith('set -eo pipefail'));
 const mock=`
expected="${fixture}"
first=$expected
mode=PTY
snapshot(){ echo "$expected"; }
tmsh(){
 if [[ "$*" == *"cd /; list recursive"* ]]; then
  echo 'sys global-settings { }'
  [[ -z "$EXISTING" ]] || echo "$EXISTING"
 elif [[ -n "$OCCUPIED" ]]; then echo 'ltm pool test { }'; fi
}
interactive_check(){ echo CLEAN; }
`;
 const clean=shell(mock+body);
 assert.equal(clean.status,0,clean.stderr);
 assert.deepEqual(parse(['PTY '+fixture,...clean.stdout.split('\n')]),parse(output));
 for(const env of [{EXISTING:'ltm profile client-ssl /Common/qa_tls { }'},
  {EXISTING:'sys file ssl-key missing.key { }'},{EXISTING:'ltm profile http missing { }'},{OCCUPIED:'yes'}]){
  const r=shell(mock+body,env);
  assert.equal(r.status,75);
  assert.equal(r.stdout,'');
 }
 const drift=shell(mock+body.replace('outcome=$(interactive_check "$@") || exit 76','outcome=CLEAN; expected=drift; snapshot(){ echo changed; }'));
 assert.equal(drift.status,75);
 assert.equal(drift.stdout,'');
});
