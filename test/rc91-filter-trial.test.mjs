import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {request88,response88} from '../scripts/rc88-recheck.mjs';
import {readReceipt} from '../scripts/rc91-review-baseline.mjs';
import {isInspection} from './rc57-authority.mjs';
import {filterScript,parseFilter,checkFilterReceipt} from './rc91-protocol-trial.mjs';
import {prepareFull,selectCases} from './ve-corpus.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const families=['apm url-filter','sys url-db url-category','ltm profile client-ssl'];
const filter='create apm url-filter /Common/rc91_filter description qa';
const qa='create apm url-filter /Common/qa_filter description qa';
const category='create sys url-db url-category /Common/rc91_category display-name qa';
const ssl='create ltm profile client-ssl /Common/rc91_ssl defaults-from /Common/clientssl';
const missing='create ltm profile client-ssl /Common/rc91_ssl defaults-from /Common/rc91_missing';
const remove='delete apm url-filter /Common/rc91_filter';
const vectors=[
  ['filter',[qa]],
  ['filter-inverse',[qa,'delete apm url-filter /Common/qa_filter']],
  ['review-filter',[filter]],
  ['review-filter-inverse',[filter,remove]],
  ['filter-category',[filter,category]],
  ['filter-category-inverse',[filter,category,'delete sys url-db url-category /Common/rc91_category',remove]],
  ['filter-ssl',[filter,ssl]],
  ['filter-ssl-inverse',[filter,ssl,'delete ltm profile client-ssl /Common/rc91_ssl',remove]],
  ['missing-parent',[filter,missing]]
].map(([id,commands])=>({id,commands}));
const vectorDigest=hash(JSON.stringify([families,vectors]));
const snapshot='17.5.1.6 0.0.25 nominal Standalone '+['a','b','c'].map(x=>x.repeat(64)).join(' ');

test('filter scope accepts no supplied input and validates and discards only the pinned batches',()=>{
  assert.equal(isInspection('filter91'),true);
  assert.equal(isInspection('filter91-write'),false);
  assert.deepEqual(JSON.parse(request88('filter-rc91').trimEnd().split('\n').at(-1)).params,
    {name:'bigip_lab_filter_rc91',arguments:{}});
  assert.throws(()=>request88('filter-rc91-write'));
  assert.throws(()=>filterScript('custom'));
  const script=filterScript(),lines=script.split('\n');
  assert.equal(hash(script),'89c73cfd6ef2d41abe08488ad9b71c5ffe041a8c14dcb1bd011771df9f7092d0');
  assert.equal(vectorDigest,'4ac1da3b580a192f6b6b42554f013329cca8e090910e6ee2e3b18cf30aacc855');
  assert.deepEqual(lines.filter(l=>l.startsWith('trial ')),vectors.map(({id,commands})=>
    "trial "+id+" '"+commands.join("' '")+"'"));
  assert.deepEqual(script.match(/submit cli transaction[^']*/g),['submit cli transaction validate-only']);
  assert.ok(script.includes("send_line 'delete cli transaction'"));
  assert.doesNotMatch(script,/commit cli|save sys|load sys|modify sys provision/);
  assert.deepEqual([...script.matchAll(/if response=\$\(\{ tmsh -q list ([a-z -]+) \| awk/g)].map(m=>m[1]),families);
  const guard=script.match(/^   \/(qa_\|rc91_[^/]+)\/ \{ used=1 \}$/m);
  assert.ok(guard);
  const collision=new RegExp(guard[1]);
  for(const name of ['qa_filter','rc91_filter','rc91_ssl','rc91_category','rc91_missing'])
    assert.match('/Common/'+name,collision);
  assert.doesNotMatch('/Common/clientssl',collision);
  assert.ok(script.includes("END { if(!NR || used) exit 1 }' || exit 75"));
  assert.equal(lines.filter(l=>l==='empty').length,2);
  assert.ok(lines.indexOf('empty')<lines.findIndex(l=>l.startsWith('trial ')));
  assert.ok(lines.lastIndexOf('empty')>lines.findLastIndex(l=>l.startsWith('trial ')));
  assert.ok(script.endsWith('empty\n[[ "$(snapshot)" = "$expected" ]] || exit 75\necho UNCHANGED\n'));
});

test('each command projection preserves its original paired merge declaration and reverses only new objects',async()=>{
  await prepareFull();
  for(const [index,part,i] of [[0,5,151],[2,'state',4],[4,'pairs',47],[6,'pairs',40],[8,'controls',40]]){
    const record=readReceipt(part);
    const rows=selectCases('rc88-full-asm-'+part);
    assert.deepEqual(rows,selectCases('rc88-full-apm-'+part));
    assert.equal(hash(JSON.stringify(rows.map(row=>hash(row.text)))),record.inputs);
    const creates=rows[i].text.trimEnd().split('\n').map(line=>{
      const [,object,fields]=/^(.+?) \{ ([^{}]+) \}$/.exec(line);
      return 'create '+object+' '+fields;
    });
    assert.deepEqual(vectors[index].commands,creates);
    for(const report of record.reports)
      assert.deepEqual(report[i],part==='controls'?[1,'MCPD_REJECTED','01020036']:[0,'ACCEPTED']);
    if(part==='controls')continue;
    const undo=creates.map(line=>'delete '+line.slice(7,line.indexOf(' ',line.indexOf('/Common/')))).reverse();
    assert.deepEqual(vectors[index+1].commands,[...creates,...undo]);
  }
});

function transcript(report){
  return ['PTY '+snapshot,...report.namespaces.map(row=>'NAMESPACE '+row.join(' ')),
    ...report.rows.map(([id,result,code])=>result==='ACCEPTED'?'DISCARDED '+id:
      result==='MCPD_REJECTED'?'REJECTED '+id+' '+code:'DETAIL '+id+' '+code.replace(':',' ')),
    'UNCHANGED',''];
}

test('filter parser rejects collisions, stale snapshots and impossible command positions',()=>{
  const report={namespaces:families.map(name=>[name.replaceAll(' ','-'),'OK']),
    rows:vectors.map(({id})=>[id,'ACCEPTED',null])};
  const lines=transcript(report);
  const parse=output=>parseFilter(output.join('\n'),snapshot);
  assert.deepEqual(parse(lines),report);
  assert.equal(parse(lines.with(9,'DETAIL filter-category-inverse 4 WARNING')).rows[5][2],'4:WARNING');
  assert.equal(parse(lines.with(12,'DETAIL missing-parent 0 UNKNOWN')).rows[8][2],'0:UNKNOWN');
  for(let i=0;i<lines.length;i++)assert.throws(()=>parse(lines.toSpliced(i,1)));
  for(const invalid of [lines.with(0,'PTY '+snapshot.replace('0.0.25','0.0.24')),lines.with(1,lines[2]),
    lines.with(1,'NAMESPACE apm-url-filter OK warning'),lines.with(3,'NAMESPACE ltm-profile-client-ssl secret'),
    lines.with(4,lines[5]),lines.with(4,'DETAIL filter 2 ERROR'),lines.with(4,'DETAIL filter 1 OK'),
    lines.with(9,'DETAIL filter-category-inverse 5 ERROR'),lines.with(12,'DETAIL missing-parent 3 ERROR'),
    lines.with(12,'REJECTED missing-parent 01020036:4'),lines.with(12,'REJECTED missing-parent 01020036:3 extra'),
    lines.with(-2,'CHANGED'),[...lines,'extra'],['x'.repeat(8193)]])
    assert.throws(()=>parse(invalid));
  assert.throws(()=>parseFilter(lines.join('\n'),snapshot.replace('Standalone','InSync')));
});

// Build only the local MCP response envelope. No transport is opened.
function response(scope,receipt){
  const name=JSON.parse(request88(scope).trimEnd().split('\n').at(-1)).params.name;
  const inputSchema={type:'object',properties:{},additionalProperties:false};
  return [[0,{protocolVersion:'2025-11-25'}],[2,{tools:[{name,inputSchema}]}],
    [3,{isError:false,content:[{type:'text',text:JSON.stringify(receipt)}]}]]
    .map(([id,result])=>JSON.stringify({jsonrpc:'2.0',id,result})).join('\n')+'\n';
}

test('the filter receipt remains bound to both original profiles, scope and validation-only status',()=>{
  const raw=readFileSync(new URL('rc91-ve-filter.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
  assert.equal(hash(raw),'cd2372b496f698950d9f1f942b021b081783ca8945bb848c2c34bda541a4d0f0');
  const receipt=JSON.parse(raw),scope='filter-rc91';
  assert.equal(checkFilterReceipt(receipt),receipt);
  assert.equal(receipt.vectorDigest,vectorDigest);
  assert.equal(receipt.perProfile,vectors.length);
  assert.deepEqual(receipt.profiles,['asm,ltm','apm,ltm']);
  assert.deepEqual(response88(scope,response(scope,receipt)),receipt);
  assert.throws(()=>response88('shared-rc91',response('shared-rc91',receipt)));
  for(const [profile,report] of receipt.reports.entries()){
    assert.deepEqual(parseFilter(transcript(report).join('\n'),snapshot),report);
    assert.deepEqual(report.namespaces,[['apm-url-filter',profile?'OK':'UNEXPECTED'],
      ['sys-url-db-url-category','OK'],['ltm-profile-client-ssl','OK']]);
    // An unavailable first command never exercised the missing-parent
    // control. Only APM reached validation and produced the MCPD error.
    assert.deepEqual(report.rows,vectors.map(({id})=>!profile?[id,'UNCLASSIFIED','1:UNEXPECTED']:
      id==='missing-parent'?[id,'MCPD_REJECTED','01020036:3']:[id,'ACCEPTED',null]));
  }
  for(const mutation of [{profiles:receipt.profiles.toReversed()},{profiles:['asm,ltm','asm,ltm']},
    {purpose:'shared-discard'},{build:'0.0.24'},{quarantines:0},{vectorDigest:hash('other')},
    {finished:receipt.started},{started:receipt.finished-1800001},{perProfile:8},{evidence:''},
    {validationOnly:false},{unchanged:false},{reports:receipt.reports.slice(0,1)}])
    assert.throws(()=>checkFilterReceipt({...receipt,...mutation}));
  for(const flag of ['rollbackVerified','serviceRecoveryVerified','historicalRecoveryVerified',
    'exclusiveWriterProven','reentryAuthorized','deploymentEnabled']){
    assert.equal(receipt[flag],false);
    assert.throws(()=>checkFilterReceipt({...receipt,[flag]:true}));
  }
  for(const row of [['filter','INCONCLUSIVE',null],['filter','UNCLASSIFIED','2:ERROR'],
    ['filter-inverse','ACCEPTED',null],['filter','MCPD_REJECTED','01020036:4']]){
    const copy=structuredClone(receipt);
    copy.reports[0].rows[0]=row;
    assert.throws(()=>checkFilterReceipt(copy));
  }
});
