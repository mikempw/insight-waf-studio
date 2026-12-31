// Synthetic inventories through the controller and guest. No controller
// connection, appliance, native worker or committed transaction is involved.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {existsSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {compileProposal,qualifyTransaction,inverseLines} from '../lib/verified-plan.mjs';
import {readback} from '../lib/plan-mcp.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const levels=id=>'sys provision ltm { level nominal }\nsys provision '+id+' { level nominal }\n';
const block=(name,body)=>name+' {\n    '+body.replaceAll('\n','\n    ')+'\n}\n';
const dns='sys dns',schedule='sys url-db download-schedule urldb';
const physicalSchedule='sys url-db download-schedule Common/urldb';
const old='name-servers { 192.0.2.19 }',next='name-servers { 192.0.2.18 }';
const dhcp='description configured-by-dhcp';
const setting=(kind,fields,shape='NONEMPTY')=>'# studio-recursive '+kind+' '+shape+'\n'+block(kind,fields);
const cases=[
 {
  kind:dns,command:'modify sys dns name-servers replace-all-with { 192.0.2.18 }',
  undo:'modify sys dns name-servers replace-all-with { 192.0.2.19 }',
  base:setting(dns,old),post:setting(dns,next),extra:'search example',
  physical:block(dns,dhcp+'\n'+old),applied:block(dns,dhcp+'\n'+next),
  drift:block(dns,'description changed\n'+next)
 },
 {
  kind:schedule,command:'modify '+schedule+' status false',undo:'modify '+schedule+' status true',
  base:setting(schedule,'status true','EMPTY'),post:setting(schedule,'status false'),extra:'interval daily',
  physical:physicalSchedule+' { }\n',applied:block(physicalSchedule,'status false'),
  drift:block(physicalSchedule,'status false\ninterval daily')
 },
 {
  kind:'auth partition',command:'create auth partition qa_studio',undo:'delete auth partition qa_studio',
  base:'auth partition Common { default-route-domain 0 }\n',
  create:'auth partition qa_studio { default-route-domain 0 }\n',extra:'role admin',
  generated:'sys folder qa_studio { }\n'
 },
 {
  kind:'cm device-group',command:'create cm device-group /Common/qa_group type sync-only',
  undo:'delete cm device-group /Common/qa_group',
  base:'cm device-group Common/device_trust_group { }\n',
  create:'cm device-group Common/qa_group { type sync-only }\n',extra:'devices { Common/peer { } }'
 },
 {
  kind:'cm traffic-group',command:'create cm traffic-group /Common/qa_group description qa',
  undo:'delete cm traffic-group /Common/qa_group',
  base:'cm traffic-group Common/traffic-group-local-only { }\n',
  create:'cm traffic-group Common/qa_group { description qa }\n',extra:'auto-failback enabled'
 }
];
for(const {kind,command,undo,base,post,create,extra} of cases){
 const rows=compileProposal(command);
 const before=levels('asm')+base,after=levels('asm')+(post??base+create);
 test(kind+' routes one exact change through review, inverse validation and readback',async()=>{
  assert.equal(rows.length,1);
  assert.equal(rows[0].extension,true);
  assert.equal(rows[0].kind,kind);
  for(const id of ['asm','apm']){
   const raw=levels(id)+base;
   const result=await qualifyTransaction(raw,command);
   assert.equal(result.decision,'REVIEW');
   assert.deepEqual(result.risks.map(r=>r.code),['SCOPED_FIELDS']);
   assert.equal(result.baseline,hash(raw));
   assert.equal(result.modeled,hash(raw));
   assert.equal(result.undo,undo);
   assert.deepEqual(inverseLines(rows,result.undo),[undo]);
   readback(rows,levels(id)+(post??base+create),result.undo);
  }
 });
 test(kind+' rejects duplicate, malformed, mixed and unmodeled input',async()=>{
  assert.throws(()=>compileProposal(command+'\n'+command),/EXTENDED_SINGLE_OPERATION/);
  assert.throws(()=>compileProposal(command+'\ncreate ltm node /Common/example address 192.0.2.1'),/EXTENDED_SINGLE_OPERATION/);
  assert.throws(()=>compileProposal(command+'; quit'),/UNSUPPORTED_SYNTAX/);
  assert.throws(()=>compileProposal(command+' extra'),/UNSUPPORTED_TASK/);
  for(const script of [undo+' extra',undo+'\n'+undo,'delete cm traffic-group /Common/other']){
   assert.throws(()=>inverseLines(rows,script),/UNSUPPORTED_INVERSE/);
   assert.throws(()=>readback(rows,after,script),/UNSUPPORTED_INVERSE/);
  }
  for(const raw of [before+base,before.slice(0,-2),before.replace('asm','gtm'),before+'sys ntp { }\n',after])
   await assert.rejects(qualifyTransaction(raw,command));
  for(const raw of [before,after+(create??post),after.slice(0,-2),after.replace(/}\n$/,extra+' }\n')])
   assert.throws(()=>readback(rows,raw,undo));
  const forged=[{...rows[0],object:'unreviewed'}];
  assert.throws(()=>readback(forged,after,undo),/UNSUPPORTED_INVERSE/);
 });
}

test('the old resolver is bound by review, even when two inverse forms are syntactically valid',async()=>{
 const {base,post,command,undo}=cases[0];
 const original=await qualifyTransaction(levels('asm')+base,command);
 const empty=await qualifyTransaction(levels('asm')+setting(dns,'name-servers none','EMPTY'),command);
 assert.notEqual(original.baseline,empty.baseline);
 assert.equal(original.undo,undo);
 assert.equal(empty.undo,'modify sys dns name-servers none');
 readback(compileProposal(command),levels('asm')+post,empty.undo);
});

test('reserved group names, reverse-only forms and excluded telemetry cannot enter the proposal',()=>{
 for(const command of ['create cm device-group /Common/gtm type sync-only',
  'create cm device-group /Common/datasync-device-other-dg type sync-only',
  'modify sys dns name-servers none',cases[1].undo,
  'modify analytics global-settings offbox-protocol tcp offbox-tcp-addresses { 192.0.2.18 } offbox-tcp-port 514'])
  assert.throws(()=>compileProposal(command),/UNSUPPORTED_TASK/);
});

const read=name=>readFileSync(new URL('../'+name,import.meta.url),'utf8').replaceAll('\r\n','\n');
const guest=read('lib/plan-guest.sh');
const start=guest.indexOf('\nother(){'),end=guest.indexOf('\nexpected=$first',start);
const digest=read('offline/src/probe.sh').split('\n').find(line=>line.startsWith('digest()'));
assert.ok(start>=0&&end>start&&digest);
const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const script=['set -o pipefail',digest,read('lib/plan-domain.sh'),read('lib/plan-times.sh'),guest.slice(start,end),
 'tmsh(){',
 ' if [[ "$*" = "-q list sys provision level" ]]; then printf "sys provision ltm {\\n    level nominal\\n}\\nsys provision %s {\\n    level nominal\\n}\\n" "${profile:-asm}";return;fi',
 ' [[ $# = 3 && $1 = -q && $2 = -c && $3 = "cd /; list recursive" ]] || return 91',
 ' printf "%s" "$listing"',
 '}',
 'format=2',
 'interface_refs=""',
 'listing=$prior',
 'untouched=$(other original) || exit 41',
 '[[ $untouched =~ ^[a-f0-9]{64}$ ]] || exit 42',
 'listing=$applied',
 'untouched_after || exit 43',
 'listing=$drift',
 'changed=$(other changed) || exit 44',
 '[[ $changed =~ ^[a-f0-9]{64}$ && $changed != "$untouched" ]] || exit 45',
 'if untouched_after; then exit 46; fi',
 'listing=$status_drift',
 'if untouched_after; then exit 47; fi'
].join('\n');
for(const c of cases)test(c.kind+' guest hash retains sibling fields and non-target objects',{skip},()=>{
 const [row]=compileProposal(c.command);
 const keys=c.kind===schedule?'sys url-db download-schedule /Common/urldb':
  c.kind==='auth partition'?row.key+'|sys folder '+row.object:row.key;
 const group=block('cm device-group Common/other','type sync-only');
 const neighbor=block('sys example','status true');
 const sibling=c.kind===schedule?neighbor:block(physicalSchedule,'status true');
 const prior=(c.physical??c.base)+group+sibling;
 const applied=(c.applied??c.base+c.create+(c.generated??''))+group+sibling;
 const drift=c.drift?c.drift+group+sibling:applied.replace(group,group.replace('sync-only','sync-failover'));
 const status_drift=applied.replace('status true','status false');
 assert.notEqual(status_drift,applied);
 const result=spawnSync(bash,['--noprofile','--norc','-s'],{input:script+'\n',
  env:{...process.env,keys,extension_kind:c.kind,extension_name:row.object,prior,applied,drift,status_drift},
  encoding:'utf8',timeout:30000,windowsHide:true
 });
 assert.ifError(result.error);
 assert.equal(result.status,0,result.stderr||'Guest projection failed at '+result.status);
});

test('APM partition accounts for precisely the two stock sandboxes on creation',{skip},()=>{
 const c=cases.find(c=>c.kind==='auth partition');
 const prior=c.base+block('sys example','status true');
 const applied=prior+"apm resource sandbox qa_studio/citrix-client-package {\n    base-uri /qa_studio/public/citrix\n    description \"Sandbox for Citrix client package files\"\n    partition qa_studio\n}\napm resource sandbox qa_studio/hosted-content {\n    base-uri /qa_studio/public/share\n    description \"Sandbox for static contents\"\n    partition qa_studio\n}\nauth partition qa_studio { }\nsys folder qa_studio {\n    device-group none\n    inherited-devicegroup true\n    inherited-traffic-group true\n    traffic-group Common/traffic-group-1\n}\n";
 const invoke=patch=>spawnSync(bash,['--noprofile','--norc','-s'],{input:script+'\n',
  env:{...process.env,keys:'auth partition qa_studio|sys folder qa_studio',extension_kind:c.kind,
   extension_name:'qa_studio',profile:'apm',prior,applied,drift:applied+'sys extra { }\n',
   status_drift:applied.replace('status true','status false'),...patch},
  encoding:'utf8',timeout:30000,windowsHide:true
 });
 const ok=invoke({});
 assert.equal(ok.status,0,ok.stderr);
 for(const changed of [applied.replace('/public/share','/public/unknown'),applied.replace('Citrix','Other'),
  applied.replace('    partition qa_studio','    partition Common'),applied.replace('    description','    extra true\n    description'),
  applied.replace(/apm resource sandbox qa_studio\/hosted-content [^}]*}\n/,''),
  applied+'apm resource sandbox qa_studio/another { }\n'])
  assert.equal(invoke({applied:changed}).status,43);
 assert.equal(invoke({profile:'asm'}).status,43);
 assert.equal(invoke({prior:applied}).status,41);
});
