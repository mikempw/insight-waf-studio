import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import hidden from './rc46-hidden.json' with {type:'json'};
import {singletons} from './rc46-platform.mjs';
import {namespaces88,readback,readbackScript88,parseReadback88} from './rc88-readback.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const host='192.0.2.22';
const global='sys global-settings { hostname private.example.invalid }\n';
const empty='analytics global-settings { }\n';
function bind(modules='asm,ltm',listing=global+empty){
 return {host,modules,snapshot:'17.5.1.6 0.0.25 nominal Standalone '+[listing,global,''].map(hash).join(' ')};
}

test('only the historical namespaces and singleton queries are present',()=>{
 assert.deepEqual(namespaces88,[...new Set(hidden.map(([,kind])=>kind).concat('apm aaa ldap'))]);
 assert.equal(namespaces88.length,14);
 const script=readbackScript88(bind());
 assert.doesNotMatch(script,/\b(modify|create|delete|save|load|merge|validate|submit|transaction|mktemp|tee|scp)\b/);
 for(const kind of namespaces88)assert.ok(script.includes("namespace '"+kind+"'"));
 for(const [query,before] of singletons.values()){
  assert.ok(script.replaceAll("' '",' ').includes("prior '"+query+' '+before+"'"));
 }
 for(const bad of [{...bind(),modules:'asm,apm,ltm'},{...bind(),host:'root@localhost'},
    {...bind(),snapshot:bind().snapshot+' x'},{...bind(),snapshot:bind().snapshot.replace('17.5.1.6','17.5.1.5')},
    {...bind(),input:'unexpected'}])assert.throws(()=>readbackScript88(bad));
 // No socket, no credential and no valid transport are supplied in this test.
 assert.throws(()=>readback([],bind()));
});

function run(modules='asm,ltm',listing=global+empty,edit=script=>script){
 const binding=bind(modules,listing);
 // bash functions intercept every tmsh invocation, including snapshot().
 // No SSH transport, appliance, credential or configuration file is used.
 const fake=`
tmsh(){
 case "$*" in
 '-q show sys version') printf 'Version 17.5.1.6\\nBuild 0.0.25\\n';;
 '-q show cm sync-status') echo 'Status Standalone';;
 '-q list sys provision ltm level') echo 'level nominal';;
 '-q list sys provision level') printf '%s' '${modules.split(',').map(m=>'sys provision '+m+' {\n level nominal\n}\n').join('')}';;
 '-q -c cd /; list recursive') printf '%s' '${listing}';;
 '-q list sys global-settings hostname') printf '%s' '${global}';;
 '-q -c cd /; list ltm node recursive;'*|'-q -c cd /; list net vlan recursive;'*) return 0;;
 '-q -c list sys ntp servers') printf 'sys ntp {\\n servers none\\n}\\n';;
 '-q -c list analytics global-settings offbox-protocol offbox-tcp-addresses offbox-tcp-port') echo 'analytics global-settings { offbox-protocol none offbox-tcp-addresses none offbox-tcp-port 0 }';;
 '-q -c list sys url-db download-schedule urldb status') echo 'sys url-db download-schedule urldb { status true }';;
 '-q -c list sys provision sslo level') echo 'sys provision sslo { level none }';;
 '-q -c list apm profile access') echo 'Syntax Error: unexpected argument "access"' >&2; return 1;;
 '-q -c list apm aaa ldap') echo 'apm aaa ldap /Common/private-example { }';;
 '-q -c list pem policy') echo 'private-permission-denied'; return 1;;
 '-q -c list '*) return 0;;
 *) return 1;;
 esac
}
`;
 const result=spawnSync('bash',['-s'],{input:edit(fake+readbackScript88(binding)),encoding:'utf8',timeout:10000});
 assert.doesNotMatch(result.stdout+result.stderr,/private|[a-f0-9]{64}/);
 return {...result,binding};
}

test('both permitted profiles report only bounded redacted statuses',{skip:process.platform!=='linux'},()=>{
 for(const modules of ['asm,ltm','apm,ltm']){
  const {binding,status,stdout}=run(modules);
  assert.equal(status,0);
  const report=parseReadback88(stdout,binding);
  assert.equal(report.modules,modules);
  assert.equal(report.unchanged,true);
  assert.equal(report.namespaces['apm profile access'],'HIDDEN');
  assert.equal(report.namespaces['apm aaa ldap'],'READABLE');
  assert.equal(report.namespaces['pem policy'],'UNKNOWN');
  assert.deepEqual(report.settings,{ntp:'MATCH',analytics:'MATCH',schedule:'MATCH',sslo:'MATCH',analyticsStanza:'EMPTY'});
  for(const malformed of [stdout.replace('UNCHANGED','CHANGED'),stdout.replace('READABLE','PASS'),
   stdout.replace('namespace-1 ','namespace-0 '),stdout.replace('MATCH','true'),stdout+'extra\n']){
   assert.throws(()=>parseReadback88(malformed,binding));
  }
 }
});

test('absence, nonempty analytics, changed settings and unknown responses are distinct',{skip:process.platform!=='linux'},()=>{
 for(const [contents,expected] of [['','ABSENT'],['analytics global-settings { offbox-tcp-port 514 }\n','NONEMPTY'],[empty+empty,'UNKNOWN']]){
  const {binding,status,stdout}=run('asm,ltm',global+contents,s=>s.replace('status true','status false').replace("echo 'sys provision sslo { level none }'","return 1"));
  assert.equal(status,0);
  const {settings}=parseReadback88(stdout,binding);
  assert.equal(settings.analyticsStanza,expected);
  assert.equal(settings.schedule,'DIFFERENT');
  assert.equal(settings.sslo,'UNKNOWN');
 }
});

test('mismatched initial and final snapshots or provisioning never report unchanged',{skip:process.platform!=='linux'},()=>{
 for(const change of [
  s=>s.replace('Version 17.5.1.6','Version 17.5.1.5'),
  s=>s.replace('sys provision asm {','sys provision afm {'),
  s=>s.replace('level nominal\n}', 'level minimum\n}'),
  s=>s.replace('\nbound\necho UNCHANGED','\nsnapshot(){ echo changed; }\nbound\necho UNCHANGED')
 ]){
  const {status,stdout}=run('asm,ltm',global+empty,change);
  assert.notEqual(status,0);
  assert.doesNotMatch(stdout,/UNCHANGED/);
 }
});

test('namespace success requires empty output or complete expected-family listings',{skip:process.platform!=='linux'},()=>{
 const kind='apm aaa ldap';
 const object=kind+' /Common/private-example { }';
 const nested=kind+' private-second {\n    description "private } { value"\n    pool {\n        child { }\n    }\n}';
 for(const [reply,expected] of [
  ['','READABLE'],[object,'READABLE'],[object+'\n'+nested,'READABLE'],
  ['private-permission-denied','UNKNOWN'],['Syntax Error: unexpected argument "ldap"','UNKNOWN'],
  ['01070734:3: private failure','UNKNOWN'],['Warning: private output\n'+object,'UNKNOWN'],
  [object+'\nprivate noise','UNKNOWN'],[object+' trailing','UNKNOWN'],
  [object.replace('ldap','radius'),'UNKNOWN'],[object+'\n'+object.replace('ldap','radius'),'UNKNOWN'],
  [kind+' { }','UNKNOWN'],[kind+' private-other {','UNKNOWN'],[object+' }','UNKNOWN'],
  [nested.replace('    pool {','    Permission denied\n    pool {'),'UNKNOWN'],
  [nested.replace('private } { value"','private } { value'),'UNKNOWN'],
  [nested.slice(0,-1),'UNKNOWN']
 ]){
  const {status,stdout,binding}=run('asm,ltm',global+empty,s=>
   s.replace("echo '"+object+"'","printf '%s' '"+reply+"'"));
  assert.equal(status,0);
  assert.equal(parseReadback88(stdout,binding).namespaces[kind],expected,reply);
 }
});

test('all frozen review family queries are fixed reads with ordered, bounded output',async()=>{
 const {reviewFamilies,reviewListingScript,parseReviewListing}=await import('./rc88-readback.mjs');
 assert.equal(reviewFamilies.length,55);
 assert.equal(new Set(reviewFamilies).size,55);
 const script=reviewListingScript(bind());
 assert.doesNotMatch(script,/\b(modify|create|delete|save|load|merge|validate|submit|transaction|mktemp|tee|scp)\b/);
 assert.equal((script.match(/; review_namespace '/g)??[]).length,55);
 const text=reviewFamilies.map((k,i)=>{
  assert.match(k,/^[a-z0-9-]+(?: [a-z0-9-]+)+$/);
  assert.ok(script.includes("namespace '"+k+"'"));
  return 'namespace-'+i+' '+(i===1?'UNKNOWN':i===2?'HIDDEN':'READABLE')+'\n';
 }).join('')+'ntp MATCH\nanalytics MATCH\nschedule MATCH\nsslo MATCH\nanalyticsStanza ABSENT\nUNCHANGED\n';
 const parsed=parseReviewListing(text,bind());
 assert.deepEqual(Object.keys(parsed.namespaces),reviewFamilies);
 assert.equal(parsed.namespaces[reviewFamilies[1]],'UNKNOWN');
 for(const bad of [text.replace('namespace-53','namespace-52'),text+'private',text.replace('UNKNOWN','ACCEPTED'),
  text.replace('namespace-12 READABLE\n',''),text.trim()])assert.throws(()=>parseReviewListing(bad,bind()));
});

test('expanded visibility leaves both original RC.88 scripts byte-identical to 21c7d6e',()=>{
 for(const [modules,digest] of [
  ['asm,ltm','72f4b765f499804f4eb649260dd9ddb61c0c8440a0e08d6170a26ed598a2dffa'],
  ['apm,ltm','6a3560167b90a49ea01c74a2ab1e0205c58b2531bfde55ac26835aae979aaa68']
 ]){
  const snapshot='17.5.1.6 0.0.25 nominal Standalone'+(' '+'a'.repeat(64)).repeat(3);
  assert.equal(hash(readbackScript88({host:'192.0.2.5',modules,snapshot})),digest);
 }
});

test('narrow reads accept only complete partition rows for the three ambiguous families',
 {skip:process.platform!=='linux'},async()=>{
 const {partitionProbe,reviewListingScript}=await import('./rc88-readback.mjs');
 assert.ok(reviewListingScript(bind()).includes(partitionProbe()));
 const run=(mode,answer,exit=0,kind='ltm rule')=>{
  const r=spawnSync('/bin/bash',['-c',`
   set -eo pipefail
   namespace(){ echo "${mode}"; }
   tmsh(){ [[ "$3" = "list ${kind} partition" ]] || exit 1;printf '%s' "$ANSWER";return ${exit}; }
   ${partitionProbe()}
   review_namespace '${kind}'
  `],{env:{ANSWER:answer},encoding:'utf8'});
  assert.equal(r.status,0);
  return r.stdout.trim();
 };
 const valid='ltm rule _sys_sample {\n    partition Common\n}\n';
 assert.equal(run('UNKNOWN',valid),'READABLE');
 assert.equal(run('HIDDEN',valid),'HIDDEN');
 assert.equal(run('UNKNOWN',valid,1),'UNKNOWN');
 assert.equal(run('UNKNOWN',valid.replace('ltm rule _sys_sample','security log profile "Log all requests"'),0,'security log profile'),'READABLE');
 assert.equal(run('UNKNOWN',valid.replace('ltm rule','gtm pool a'),0,'gtm pool a'),'UNKNOWN');
 for(const text of ['',valid.slice(0,-2),valid+'warning',valid.replace('partition','private'),valid.replace('ltm rule','ltm pool')])
  assert.equal(run('UNKNOWN',text),'UNKNOWN');
});

test('the built-in TCP monitor accepts only an exact interval and timeout response',
 {skip:process.platform!=='linux'},async()=>{
 const {partitionProbe}=await import('./rc88-readback.mjs');
 const text='ltm monitor tcp /Common/tcp {\n    interval 5\n    timeout 16\n}\n';
 const run=answer=>{
  const r=spawnSync('/bin/bash',['-c',`set -eo pipefail
   namespace(){ echo UNKNOWN; }
   tmsh(){ [[ "$3" = 'list ltm monitor tcp /Common/tcp interval timeout' ]] || exit 1;printf '%s' "$ANSWER"; }
   ${partitionProbe()}
   review_namespace 'ltm monitor tcp'
  `],{env:{ANSWER:answer},encoding:'utf8'});
  assert.equal(r.status,0);
  return r.stdout.trim();
 };
 const observed=text.replace('/Common/tcp','tcp').replace('    interval','    adaptive disabled\n    interval');
 assert.equal(run(text),'READABLE');
 assert.equal(run(observed),'READABLE');
 for(const bad of [observed.replace('disabled','other'),observed.replace('disabled','disabled\n    adaptive disabled'),
  '',text.replace('timeout','interval'),text+'warning',text.replace('/Common/tcp','other'),text.replace('5','x')])
  assert.equal(run(bad),'UNKNOWN');
});
