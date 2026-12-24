import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {request88} from '../scripts/rc88-recheck.mjs';
import {isInspection} from './rc57-authority.mjs';
import {orderVectors} from './rc91-order-vectors.mjs';
import {checkOrderReceipt,checkProtocolReceipt,confirmOrder,confirmProtocol,orderScript,protocolScript} from './rc91-protocol-trial.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const vectors=orderVectors(),script=orderScript();
const text=readFileSync(new URL('rc91-ve-order.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
const receipt=JSON.parse(text);
const scriptPin='4a7e237fb0e3e17e1e364d1ef052f1b0f9f17941a83717767076a2b7e6590e66';
const snapshot='17.5.1.6 0.0.25 nominal Standalone '+['a','b','c'].map(x=>x.repeat(64)).join(' ');
const rejected=new Map([
 ['https-leave-pool','01020036:3'],['https-referenced-pool','01020036:3'],
 ['scoped-leave-pool','01020036:3'],['scoped-referenced-pool','01020036:3'],
 ['scoped-vlan-first','01070623:3']
]);
const expected=vectors.map(({id})=>[id,rejected.has(id)?'MCPD_REJECTED':'ACCEPTED',rejected.get(id)??null]);

test('only the fixed order tool and scoped create/delete transcripts can use the pinned protocol guards',()=>{
 const request=JSON.parse(request88('order-rc91').trimEnd().split('\n').at(-1));
 assert.deepEqual(request.params,{name:'bigip_lab_order_rc91',arguments:{}});
 assert.ok(isInspection('order91'));
 assert.throws(()=>request88('order-rc91 --custom'));
 assert.throws(()=>orderVectors([]));
 assert.throws(()=>orderScript('custom'));
 assert.equal(hash(script),scriptPin);
 const template=protocolScript();
 const guards=s=>[s.slice(0,s.indexOf('\ntrial ')),s.slice(s.lastIndexOf('\nempty\n'))];
 assert.deepEqual(guards(script),guards(template));
 assert.deepEqual(script.match(/submit cli transaction[^']*/g),['submit cli transaction validate-only']);
 assert.ok(script.includes("send_line 'delete cli transaction'"));
 assert.doesNotMatch(script,/commit cli|save sys|load sys|modify sys provision/);
 assert.deepEqual(script.split('\n').filter(l=>l.startsWith('trial ')),
  vectors.map(r=>'trial '+r.id+" '"+r.commands.join("' '")+"'"));
 assert.ok(Object.isFrozen(vectors));
 assert.equal(vectors.length,20);
 assert.equal(new Set(vectors.map(r=>hash(r.commands.join('\n')))).size,20);
 for(const {id,commands} of vectors){
  assert.ok(commands.length<=12&&Object.isFrozen(commands));
  const forward=vectors.find(v=>v.id===id.split('-')[0]+'-forward').commands;
  assert.deepEqual(commands.slice(0,forward.length),forward);
  const created=new Set();
  for(const line of forward){
   const m=/^create ((?:ltm (?:node|pool|virtual|profile server-ssl)|net vlan) \/Common\/qa_[a-z_]+)(?: [a-zA-Z0-9._:/{} -]{1,700})?$/.exec(line);
   assert.ok(m&&!created.has(m[1]));
   created.add(m[1]);
   assert.doesNotMatch(line,/\b(?:interfaces|tag|cert|key|password|credential|secret)\b/i);
  }
  for(const line of commands.slice(forward.length)){
   assert.ok(line.startsWith('delete ')&&created.delete(line.slice(7)));
  }
  if(id.endsWith('-forward'))assert.equal(created.size,forward.length);
  else if(id.endsWith('-referenced-pool'))assert.equal(created.size,forward.length-1);
  else assert.equal(created.size,id.includes('-leave-')?1:0);
 }
});

test('the LF-pinned receipt preserves both validation-only outcomes even when a valid residual remains',()=>{
 assert.equal(hash(text),'fb9409b2376f05749ebbed2607a14b19c4ff291690bbccf94ec596452e8bd00f');
 assert.equal(checkOrderReceipt(receipt),receipt);
 assert.equal(receipt.vectorDigest,hash(JSON.stringify(vectors)));
 assert.deepEqual(receipt.profiles,['asm,ltm','apm,ltm']);
 assert.deepEqual(receipt.reports,[expected,expected]);
 for(const report of receipt.reports){
  assert.equal(report.filter(r=>r[1]==='ACCEPTED').length,15);
  assert.equal(report.filter(([id,status])=>id.includes('-leave-')&&status==='ACCEPTED').length,5);
 }
 assert.deepEqual([receipt.purpose,receipt.status,receipt.perProfile,receipt.quarantines],
  ['order-discard','HOLD',20,2]);
 assert.ok(receipt.validationOnly&&receipt.unchanged);
 for(const key of ['rollbackVerified','serviceRecoveryVerified','historicalRecoveryVerified',
  'exclusiveWriterProven','reentryAuthorized','deploymentEnabled'])assert.equal(receipt[key],false);
 assert.throws(()=>checkProtocolReceipt(receipt));
});

test('wrong scope, substituted rows, invalid codes or elevated authorizations invalidate the receipt',()=>{
 for(const edit of [
  x=>x.purpose='protocol-discard',x=>x.profiles.reverse(),x=>x.perProfile--,x=>x.quarantines--,
  x=>x.vectorDigest='e'.repeat(64),x=>x.evidence=x.vectorDigest,x=>x.started=x.finished,
  x=>x.finished=Date.now()+60000,x=>x.unchanged=false,x=>x.validationOnly=false,
  x=>x.rollbackVerified=true,x=>x.serviceRecoveryVerified=true,x=>x.deploymentEnabled=true,
  x=>x.exclusiveWriterProven=true,x=>x.historicalRecoveryVerified=true,x=>x.reentryAuthorized=true,
  x=>x.reports[0].reverse(),x=>x.reports[1].pop(),x=>x.reports[0][0][1]='COMMITTED',
  x=>x.reports[0][6][2]='01020036:4',x=>x.reports[1][6][2]=null,x=>x.reports[0][0][2]='01020036:3',
  x=>x.reports[1][0].push('private output'),x=>x.extra=true
 ]){
  const other=structuredClone(receipt);
  edit(other);
  assert.throws(()=>checkOrderReceipt(other));
 }
});

const output=['PTY '+snapshot,...expected.map(([id,,code])=>code?'REJECTED '+id+' '+code:'DISCARDED '+id),'UNCHANGED',''];
const parse=lines=>confirmOrder(lines.join('\n'),snapshot);
test('parser binds all 20 results to the original snapshot and never treats an unknown as accepted',()=>{
 assert.deepEqual(parse(output),expected);
 assert.throws(()=>confirmProtocol(output.join('\n'),snapshot));
 const unknown=parse(output.with(1,'INCONCLUSIVE https-forward'));
 assert.deepEqual(unknown[0],['https-forward','INCONCLUSIVE',null]);
 for(const [i] of output.entries())assert.throws(()=>parse(output.filter((_,j)=>j!==i)));
 for(const altered of [output.with(0,'PTY '+snapshot.replace('0.0.25','0.0.26')),
  output.with(1,output[2]),output.with(-2,'CHANGED'),output.concat(''),
  output.with(7,'REJECTED https-leave-pool 01020036:3: device text'),
  output.with(7,'REJECTED https-leave-pool 01020036:4'),
  output.with(7,'REJECTED https-leave-pool 01020036:3 01070623:3')])assert.throws(()=>parse(altered));
});

test('synthetic local shell refuses occupied inventory, unavailable listings, failed discards and drift',
 {skip:process.platform!=='linux'},()=>{
 assert.equal(hash(script),scriptPin);
 assert.equal(spawnSync('/bin/bash',['-n'],{input:script}).status,0);
 // Run only the inventory and result handling fragment, substituting local
 // shell functions for every external check. No PTY or device transport.
 const body=script.slice(script.indexOf('set -eo pipefail\nunset LC_ALL'));
 assert.ok(body.startsWith('set -eo pipefail'));
 assert.doesNotMatch(body,/\/bin\/script|ssh |coproc|send_line/);
 const mock=`
expected="${snapshot}"
first=$expected
mode=PTY
snapshot(){ echo "$expected"; }
tmsh(){
 if [[ "$*" = *'cd /; list recursive'* ]]; then
  [[ "$FAULT" != list ]] || return 1
  [[ "$FAULT" != empty ]] || return 0
  echo 'sys global-settings { }'
  [[ -z "$EXISTING" ]] || echo "$EXISTING"
 elif [[ -n "$OCCUPIED" ]]; then echo "$OCCUPIED"; fi
}
interactive_check(){
 [[ "$FAULT" != discard ]] || return 1
 case "$id" in
  *-leave-pool|*-referenced-pool) echo 'REJECTED 01020036:3';;
  scoped-vlan-first) echo 'REJECTED 01070623:3';;
  *) echo CLEAN;;
 esac
}
`;
 const simulate=(env,program=body)=>spawnSync('/bin/bash',['-c',mock+program],{env,encoding:'utf8',timeout:5000});
 const clean=simulate({});
 assert.equal(clean.status,0,clean.stderr);
 assert.deepEqual(parse(['PTY '+snapshot,...clean.stdout.split('\n')]),expected);
 for(const env of [
  {EXISTING:'ltm profile server-ssl /Common/qa_tls { }'},{EXISTING:'ltm profile server-ssl qa_tls { }'},
  {OCCUPIED:'ltm node /Common/qa_backend_a { }'},{OCCUPIED:'net vlan /Common/qa_edge { }'},
  {OCCUPIED:'ltm pool /Common/qa_origin { }'},{OCCUPIED:'ltm virtual /Common/qa_vip { }'},
  {FAULT:'list'},{FAULT:'empty'},{FAULT:'discard'}
 ]){
  const r=simulate(env);
  assert.equal(r.status,env.FAULT==='discard'?76:75);
  assert.equal(r.stdout,'');
 }
 const drift=simulate({},body.replace('outcome=$(interactive_check "$@") || exit 76',
  'outcome=CLEAN; snapshot(){ echo changed; }'));
 assert.equal(drift.status,75);
 assert.equal(drift.stdout,'');
});
