// Local synthetic listings only. The shell fixture defines tmsh itself,
// drops all diagnostics, and supplies the inventory over a private pipe.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {existsSync} from 'node:fs';
import {join} from 'node:path';
import {original107,original107Rows,parseOriginal107} from './original107-diagnostic.mjs';

const sha=s=>createHash('sha256').update(s).digest('hex');
const python=process.platform==='win32'?'python':'python3';
const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const parser=original107.split("/usr/bin/python -E -S -B -c '")[1].split("' 2>/dev/null")[0].replaceAll("'\\''","'");
const options=input=>({input,encoding:'utf8',timeout:12000,maxBuffer:3000});
function run(input,{shell=false,fail=false,status=0}={}){
 let result;
 if(shell){
  const fake=[
   'exec 3<&0',
   'tmsh(){',
   ' [[ $# == 3 && $1 == -q && $2 == -c && $3 == "cd /; list recursive" && $LC_ALL == C ]] || return 98',
   ' echo suppressed-diagnostic >&2',
   ' cat <&3 || return 97',
   ' return '+status,
   '}',
   original107.replace('/usr/bin/python ',python+' ')
  ].join('\n');
  result=spawnSync(bash,['--noprofile','--norc','-c',fake],{...options(input),env:{...process.env,MSYS2_ARG_CONV_EXCL:'*'}});
 }else result=spawnSync(python,['-E','-S','-B','-c',parser],options(input));
 assert.ifError(result.error);
 assert.equal(result.stderr,'');
 if(fail){
  assert.equal(result.stdout,'');
  assert.equal(result.status,shell?65:1);
  return;
 }
 assert.equal(result.status,0);
 assert.match(result.stdout,/^(?:[0-9a-f]{64}\n){20}$/);
 const rows=parseOriginal107(result.stdout);
 assert.equal(rows.raw,sha(input));
 return rows;
}

const ssl='sys file ssl-key Common/fixture.key {\n    passphrase $M$synthetic\n    revision 2\n}\n';
const peer='sys db private-remainder {\n    value "redacted-only-in-digest"\n}\n';
const status='sys software update-status Common/status {\n    available none\n}\n';
const update='sys software update {\n    check-status failure\n    errors 3\n    frequency weekly\n}\n';
const active='net interface 1.1 {\n    media-active 10000T-FD\n    description test-port\n}\n';
const html='security bot-defense profile Common/test {\n    description "html\n'+
 'sys file ssl-key Common/decoy {\n}\nmarkup } with escaped \\" quote"\n}\n';
const examples=[
 ['sslCertificates','sys file ssl-cert Common/fixture.crt { }\n'],
 ['sslProfiles','ltm profile client-ssl Common/client {\n    cert-key-chain {\n        default { }\n    }\n}\n'],
 ['disk','sys disk logical-disk test {\n    vg-free 32904\n}\n'],
 ['management','sys management-route default { }\n'],
 ['dns','sys dns {\n    description configured-by-dhcp\n}\n'],
 ['provisioning','sys provision apm {\n    level nominal\n}\n'],
 ['network','net route-domain Common/0 { }\n'],
 ['ltm','ltm rule Common/noop {\nwhen HTTP_REQUEST { return }\n}\n'],
 ['apm','apm url-filter Common/test { }\n'],
 ['security',html],
 ['rest',peer]
];
const listing=ssl+status+update+active+examples.map(([,raw])=>raw).join('');
test('fixed read returns only the ordered digest lines after a successful complete pipe',{skip:!existsSync(bash)},()=>{
 assert.equal(original107.match(/tmsh /g).length,1);
 assert.doesNotMatch(original107,/\b(?:modify|create|delete|save|load|submit|open|exec|python3)\b|\/config\/|\/var\//);
 assert.deepEqual(run(listing,{shell:true}),run(listing));
 run(listing,{shell:true,status:1,fail:true});
 run(listing.trimEnd(),{shell:true,fail:true});
});

test('full bytes, masked SSL and the remaining fixed families are independently comparable',()=>{
 const rows=run(listing);
 assert.deepEqual(Object.keys(rows),original107Rows);
 assert.equal(rows.sslKeys,sha(ssl));
 assert.equal(rows.sslKeyMetadata,sha(ssl.replace('$M$synthetic','<protected>')));
 assert.equal(rows.sslMasked,sha(listing.replace('$M$synthetic','<protected>')));
 assert.equal(rows.updateStatus,sha(status));
 assert.equal(rows.updateSettings,sha(update.replace('    check-status failure\n    errors 3\n','')));
 assert.equal(rows.interfaces,sha(active.replace('    media-active 10000T-FD\n','')));
 for(const [name,raw] of examples)assert.equal(rows[name],sha(raw),name);
 for(const [before,after,changed] of [
  ['$M$synthetic','$M$rotated',['sslKeys']],
  ['revision 2','revision 3',['sslMasked','sslKeys','sslKeyMetadata']],
  ['errors 3','errors 4',['sslMasked','updateCounters']],
  ['check-status failure','check-status success',['sslMasked','updateCounters']],
  ['frequency weekly','frequency daily',['sslMasked','updateSettings']],
  [status,'',['sslMasked','updateStatus']],
  ['10000T-FD','1000T-FD',['sslMasked','media']],
  ['test-port','changed-port',['sslMasked','interfaces']],
  ['private-remainder','second-remainder',['sslMasked','rest']],
  ['decoy','another',['sslMasked','security']]
 ]){
  const next=run(listing.replace(before,after));
  assert.deepEqual(original107Rows.filter(k=>rows[k]!==next[k]),['raw',...changed]);
 }
});

test('empty, truncated, duplicate, unsafe or excessive records cannot return partial results',()=>{
 for(const malformed of ['',peer.trimEnd(),peer+peer,peer+'malformed\n',peer+'}\n',peer+'tmsh: warning\n',
  peer.replace('value','val\0ue'),ssl.replace('    passphrase','  passphrase'),ssl.replace('$M$synthetic','plain'),
  ssl.replace('    revision 2','    passphrase $M$other'),update.replace('errors 3','errors 3\n    errors 4'),
  update.replace('errors 3','errors invalid'),active.replace('media-active 10000T-FD','media-active first second'),
  html.replace('quote"','quote'),peer.replace('value','unexpected '.repeat(7000)),peer.replace('value','{'.repeat(65))])
  run(malformed,{fail:true});
});

test('controller parser requires the complete untrimmed fixed-size transcript',()=>{
 const output=original107Rows.map(k=>sha(k)+'\n').join('');
 assert.deepEqual(parseOriginal107(output),Object.fromEntries(original107Rows.map(k=>[k,sha(k)])));
 for(const invalid of [null,Buffer.from(output),output.trimEnd(),output.toUpperCase(),output.replace('\n',' '),
  output+'extra',output.replace('a','g'),output.replaceAll('\n','\r\n')])assert.throws(()=>parseOriginal107(invalid));
 assert.throws(()=>parseOriginal107(output,'extra'));
});
