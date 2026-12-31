// Offline tests only. The shell fixture supplies every appliance command.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {existsSync,mkdtempSync,readdirSync,rmSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {requestCases,requestScope,requestProgram,parseRequest} from './request107.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const ref={name:'F5BIGIP2',modules:'apm,ltm',boot:hash('boot'),saved:hash('saved'),running:hash('root'),
 target:hash('target'),point:hash('point'),config:hash('configuration')};
const inputs=requestCases(),script=requestProgram(ref);
const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';

test('the four merge inputs isolate the type token and missing agent from the full rejection graph',()=>{
 const [[,bare],[,old],[,missing],[,graph]]=inputs;
 assert.equal(requestScope('2'),'70cb42457d7790316d39ec125d6525e5627a72be20d4c6680e633294734725ec');
 assert.equal(bare,'apm policy access-policy /Common/qa_request { type per-rq-policy }\n');
 assert.equal(old,graph.replace('type per-rq-policy','type per-request'));
 assert.equal(graph,'apm policy agent ending-reject /Common/qa_request_reject_ag { }\n'+missing);
 assert.match(graph,/agents \{ \/Common\/qa_request_reject_ag \{ type ending-reject \} \}/);
 assert.match(graph,/fallback next-item \/Common\/qa_request_reject/);
 assert.match(graph,/default-ending \/Common\/qa_request_reject items \{ \/Common\/qa_request_start \{ \} \/Common\/qa_request_reject \{ \} \} start-item \/Common\/qa_request_start/);
 assert.equal(graph.trimEnd().split('\n').length,4);
 assert.doesNotMatch(graph,/password|bind|profile access|ltm virtual|ending-allow|ending-deny/i);
 const copy=requestCases();copy[0][1]='other';
 assert.deepEqual(requestCases(),inputs);
 assert.throws(()=>requestScope('input'));
 assert.throws(()=>requestCases(graph));
});

test('the ASM original has its own scope, identical files and exact profile guard',()=>{
 const first=requestProgram({...ref,name:'F5BIGIP1',modules:'asm,ltm'});
 assert.throws(()=>requestScope());
 assert.throws(()=>requestScope(1));
 assert.notEqual(requestScope('1'),requestScope('2'));
 assert.equal(first,script.replace('!active["apm"]','!active["asm"]'));
 assert.ok(first.includes('!active["asm"]'));
});
test('original enrolled profile only, strictly pinned verify-merge file and no submission route',()=>{
 for(const patch of [{name:'F5BIGIP1'},{modules:'asm,ltm'},{modules:'apm,asm,ltm'},{disposableCopy:true},
  {disposableCopy:false},{boot:0},{saved:'bad'},{running:hash('root')+' '},{point:undefined},{target:null}])
  assert.throws(()=>requestProgram({...ref,...patch}));
 assert.throws(()=>requestProgram(ref,inputs));
 assert.doesNotMatch(script,/submit cli transaction(?! validate-only)|save sys config|load sys config(?! verify merge file)|probe_pair|commit_priority/);
 assert.match(script,/guard_submission && .*bigip_base.conf/);
 assert.match(script,/trap 'rm -f -- "\$f"' EXIT/);
 assert.equal(script.match(/tmsh -q load sys config verify merge file/g).length,1);
 const calls=script.split('\n').filter(line=>line.startsWith('request_probe '));
 assert.equal(calls.length,4);
 for(const [i,[id,body]] of inputs.entries())
  assert.equal(calls[i],['request_probe',id,hash(body),Buffer.from(body).toString('base64')].join(' '));
 if(!skip){
  const r=spawnSync(bash,['--noprofile','--norc','-n'],{input:script,encoding:'utf8',windowsHide:true});
  assert.equal(r.status,0,r.stderr);
 }
});

test('wrong order, wrong operation and unredacted output never become a successful check',()=>{
 for(const [i,[id]] of inputs.entries()){
  for(const merge of ['ACCEPTED','INCONCLUSIVE','REJECTED 01020036:3'])
   assert.deepEqual(parseRequest(i,id+'|'+merge+'|MERGE_ONLY'),{id,merge});
  for(const bad of ['CLEAN|CLEAN','ACCEPTED|CLEAN','ACCEPTED|MERGE_ONLY|extra','REJECTED 01020036:5|MERGE_ONLY',
   'REJECTED 01020036:3 private-value|MERGE_ONLY','ACCEPTED|MERGE_ONLY\n'])
   assert.throws(()=>parseRequest(i,id+'|'+bad),{message:'REQUEST_VALIDATION_UNCONFIRMED'});
  assert.throws(()=>parseRequest((i+1)%4,id+'|ACCEPTED|MERGE_ONLY'));
 }
});

const stub=String.raw`
set -uo pipefail
exec 3<controls
digest(){ command sha256sum | cut -c1-64; }
mktemp(){ [[ "$*" = /var/tmp/studio.XXXXXXXX ]] && command mktemp ./studio.XXXXXXXX; }
unchanged(){ [[ $scenario != drift || ! -e changed ]]; }
tmsh(){
 case "$*" in
  '-q show sys mcp-state') echo full-config-load-succeed ;;
  '-q list cm device one-line') echo 'cm device Common/device { }' ;;
  '-q list sys provision level')
   for m in apm ltm;do printf 'sys provision %s {\n    level nominal\n}\n' "$m";done
   if [[ $scenario = extra ]];then printf 'sys provision asm {\n    level nominal\n}\n';fi ;;
  '-q -c cd /; list recursive')
   if [[ $scenario = collision ]];then echo 'apm policy access-policy Common/QA_REQUEST { }'
   else echo 'sys global-settings { }';fi ;;
  '-q load sys config verify merge file '*)
   [[ $# = 8 && -f "$8" ]] || exit 1
   case "$scenario" in
    mixed) echo '01020036:3: redacted 01020066:3: other'; return 1 ;;
    warn) echo 'WARNING redacted'; echo '01020036:3: text';return 1 ;;
    drift) touch changed ;;
    alter) echo tampered >> "$8" ;;
    normal)
     if grep -q 'type per-request ' "$8" || { grep -q 'next-item' "$8" && ! grep -q '^apm policy agent ' "$8"; };then
      echo '01020036:3: simulated error detail'; return 1
     fi ;;
   esac
   echo "Validating configuration... $8" ;;
  *) return 1 ;;
 esac
}
`;
function exercise(scenario){
 const dir=mkdtempSync(join(tmpdir(),'studio-req107-'));
 try{
  const start=script.indexOf('\nrequest_profile(){');
  assert.ok(start>0);
  const controls=inputs.map(([id])=>'CHECK '+id).join('\n');
  const input="cat >controls <<'END'\n"+(scenario==='wrong'?'CHECK other':controls)+'\nEND\n'+stub+script.slice(start)+'\n';
  const r=spawnSync(bash,['--noprofile','--norc'],{cwd:dir,env:{...process.env,scenario},input,encoding:'utf8',timeout:30000,windowsHide:true});
  assert.ifError(r.error);
  assert.deepEqual(readdirSync(dir).sort(),scenario==='drift'?['changed','controls']:['controls']);
  assert.equal(r.stderr,'');
  return r;
 }finally{rmSync(dir,{recursive:true,force:true})}
}

test('synthetic merge responses are redacted, ordered and cleaned up on every verdict',{skip},()=>{
 for(const scenario of ['normal','mixed','warn']){
  const r=exercise(scenario);
  assert.equal(r.status,0);
  const lines=r.stdout.trimEnd().split('\n');
  assert.equal(lines.pop(),'UNCHANGED');
  const verdicts=lines.map((line,i)=>parseRequest(i,line).merge);
  assert.deepEqual(verdicts,scenario==='normal'?
   ['ACCEPTED','REJECTED 01020036:3','REJECTED 01020036:3','ACCEPTED']:Array(4).fill('INCONCLUSIVE'));
 }
});

test('synthetic reservation mismatch, drift, file edit, provisioning change and collision stop without a verdict',{skip},()=>{
 for(const scenario of ['wrong','drift','alter','extra','collision']){
  const r=exercise(scenario);
  assert.ok(r.status>0,scenario);
  assert.equal(r.stdout,'',scenario);
 }
});
