import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,existsSync} from 'node:fs';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {compileProposal,qualifyTransaction} from '../lib/verified-plan.mjs';
import {readback} from '../lib/plan-mcp.mjs';
import {extendedSamples} from '../public/extended-operations.mjs';
const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'requires Bash';
const guest=readFileSync(new URL('../lib/plan-guest.sh',import.meta.url),'utf8').replaceAll('\r\n','\n');
const project=guest.slice(guest.indexOf('other(){'),guest.indexOf('untouched_after(){'));
function other(keys,inventory,phase="original",profile="none"){
 const script=`set -o pipefail
format=1
tmsh(){
 if [[ $* = '-q list sys provision level' ]]; then
  printf 'sys provision ltm {\\n    level nominal\\n}\\nsys provision %s {\\n    level nominal\\n}\\n' "$profile"
 else printf "%s" "$inventory"; fi
}
digest(){ cat; }
${project}
other "$phase"`;
 const result=spawnSync(bash,['--noprofile','--norc','-c',script],{env:{...process.env,keys,inventory,phase,profile,extension_kind:profile==='none'?'':'sys url-db url-category',extension_name:'/Common/qa_category'},encoding:'utf8',timeout:20000});
 assert.equal(result.status,0,result.stderr);
 return result.stdout;
}

test('singleton scope preserves unrelated fields and objects across a change',{skip},()=>{
 const ntp='sys ntp {\n    timezone UTC\n}\n';
 const log='sys syslog {\n    include none\n}\n';
 const projected=ntp+log;
 assert.equal(other('sys ntp','sys ntp { }\n'),other('sys ntp','sys ntp {\n    servers { 198.18.78.4 }\n}\n'));
 assert.equal(other('sys syslog','sys syslog { }\n'),other('sys syslog','sys syslog {\n    remote-servers {\n        qa_studio {\n            host 198.18.78.5\n        }\n    }\n}\n'));
 for(const [key,raw] of [
  ['sys ntp',ntp.replace('    timezone','    servers { 198.18.78.4 }\n    timezone')+log],
  ['sys syslog',ntp+log.replace('    include','    remote-servers {\n        qa_studio {\n            host 198.18.78.5\n        }\n    }\n    include')]]){
  assert.equal(other(key,raw),projected);
  assert.notEqual(other(key,raw.replace('UTC','Europe/London')),projected);
  assert.notEqual(other(key,raw.replace('include none','include changed')),projected);
 }
});

test('live model requires a complete inventory, a single change and exact readback',async()=>{
 const base='sys provision ltm { level nominal }\nsys provision asm { level nominal }\nltm profile dns Common/dns { }\n';
 const [change,other]=extendedSamples;
 const rows=compileProposal(change);
 assert.throws(()=>compileProposal(change+'\n'+other),/SINGLE_OPERATION/);
 assert.throws(()=>compileProposal(change+'\nmodify ltm pool /Common/test monitor none'),/SINGLE_OPERATION/);
 await assert.rejects(qualifyTransaction('',change),/INVENTORY/);
 await assert.rejects(qualifyTransaction(base+'sys provision gtm { level nominal }\n',change),/PROVISIONING/);
 const plan=await qualifyTransaction(base,change);
 assert.equal(plan.decision,'REVIEW');
 assert.equal(plan.undo,'delete ltm profile dns /Common/studio_dns');
 const post=base+'ltm profile dns Common/studio_dns { defaults-from Common/dns }\n';
 readback(rows,post,plan.undo);
 assert.throws(()=>readback(rows,base,plan.undo));
 assert.throws(()=>readback(rows,post.replace('from Common/dns','from Common/wrong'),plan.undo));
 assert.throws(()=>readback(rows,post,plan.undo.replace('studio_dns','other')));
});

test('APM alone generates an exact empty classification pair for a new URL category',{skip},()=>{
 const key='sys url-db url-category /Common/qa_category';
 const a='ltm classification category Common/qa_category { }\n';
 const b='ltm classification url-category Common/qa_category { }\n';
 const service='sys ntp { }\n';
 const edited='sys url-db url-category Common/qa_category {\n    display-name qa\n}\n';
 const before=other(key,service,'original','apm');
 assert.equal(other(key,a+b+service+edited,'changed','apm'),before);
 assert.equal(other(key,service+edited,'changed','asm'),before);
 assert.notEqual(other(key,a+b+service+edited+a.replace('qa_category','other'),'changed','apm'),before);
 for(const invalid of [a,b,a+a,a+b+b,a+b.replace('{ }','{ extra on }')]){
  assert.throws(()=>other(key,invalid+service+edited,'changed','apm'));
 }
 assert.throws(()=>other(key,a+b+service,'original','apm'));
 assert.throws(()=>other(key,a+b+service+edited,'changed','asm'));
});
