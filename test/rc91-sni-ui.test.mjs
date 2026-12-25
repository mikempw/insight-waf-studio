import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import * as catalog from '../public/rc91-sni-examples.mjs';
import * as stack from '../public/rc91-tlsstack-examples.mjs';
import {sniDraft,sniForInputs} from '../public/rc91-sni-builder.mjs';
import {serviceComparison} from '../public/rc91-service-comparison.mjs';

const suites={sni:catalog.sniExamples(),tlsstack:stack.tlsstackExamples(),tlsfix:stack.tlsfixExamples()};
const cases=Object.values(suites).flat(),profiles=['asm,ltm','apm,ltm'];
const hash=text=>createHash('sha256').update(text).digest('hex');

test('SNI previews match declared defaults, names, requirements and listener contexts',()=>{
 assert.equal(cases.length,192);
 for(const key of ['id','text'])assert.equal(new Set(cases.map(r=>r[key])).size,cases.length);
 for(const {id,text,group} of cases)for(const profile of profiles){
  const row=sniDraft(id,profile);
  assert.deepEqual(sniForInputs(row.base,text,profile),row);
  assert.ok([row,row.request,row.entries,...row.entries].every(Object.isFrozen));
  assert.equal(row.deploymentEnabled,false);
  assert.equal(row.request.sni,'shop.example.invalid');
  assert.equal(row.text,text);
  const vip=text.split('\n').find(line=>line.startsWith('ltm virtual '));
  assert.ok(vip.includes(' destination /Common/'+row.request.destination+':'+row.request.port+' '));
  assert.equal(row.use,id.endsWith('-forward')?'enabled':id.endsWith('-disable')?'disabled':undefined);
  const definitions=[],attachments=[];
  for(const item of row.entries){
   const {role,name,parent,context,side,serverName,isDefault,require}=item;
   if(parent){
    const fields=['defaults-from '+parent,serverName&&'server-name '+serverName,
     isDefault&&'sni-default '+isDefault,require&&'sni-require '+require].filter(Boolean);
    definitions.push('ltm profile '+side+'-ssl '+name+' { '+fields.join(' ')+' }');
   }else assert.ok(['Missing','Built-in'].includes(role));
   if(role==='Parent'||role==='Detached'){
    assert.equal(vip.includes(name+' '),false);
    assert.equal(role==='Parent',row.entries.some(e=>e.parent===name));
   }else{
    if(!attachments.some(a=>a.startsWith(name+' ')))attachments.push(name+' { '+(context?'context '+context+' ':'')+'}');
    if(role==='Missing')assert.equal(text.includes('-ssl '+name+' {'),false);
   }
  }
  assert.deepEqual(definitions.sort(),text.split('\n').filter(l=>l.startsWith('ltm profile ')).sort(),id);
  assert.ok(vip.includes('/Common/tcp { } '+(id.endsWith('-nohttp')?'':'/Common/http { } ')+attachments.join(' ')+' }'),id);
  assert.equal(row.entries.filter(e=>e.role==='Ambiguous').length,id.endsWith('-collision')?2:0,id);
  assert.equal(row.service,text.includes('ltm virtual /Common/tls91_vip '));
  const n=group==='bridge'?2:1;
  for(const [role,variant] of [['Missing','missing'],['Detached','detached']]){
   assert.equal(row.entries.filter(e=>e.role===role).length,id===group+'-'+variant?n:0,id);
  }
 }
});

test('an edited profile, listener, profile inventory or baseline clears exact SNI bindings',async()=>{
 for(const profile of profiles)for(const id of ['bridge-both','access-parent','protected-two']){
  const {base,text,request}=sniDraft(id,profile);
  for(const args of [[base,text+' ',profile],[base+' ',text,profile],[base,text,null],
    [base,text,profiles.find(p=>p!==profile)],[base,text.replace('sni-default true','sni-default false'),profile],
    [base,text.replace(request.destination,'198.51.100.185'),profile],[base,text.replaceAll('91_','92_'),profile]]){
   assert.equal(sniForInputs(...args),null);
   assert.equal(await serviceComparison(...args),null);
  }
 }
 assert.throws(()=>sniDraft('bridge-other','asm,ltm'));
 assert.throws(()=>sniDraft('bridge-standard','ltm'));
});

test('paired SNI suggestions require an accepted alternative with separate review and rollback',async t=>{
 const observations=new Map();
 for(const [suite,rows] of Object.entries(suites)){
  const record=JSON.parse(readFileSync(new URL('rc91-ve-matrix-'+suite+'.json',import.meta.url)));
  assert.equal(record.inputs,hash(JSON.stringify(rows.map(r=>hash(r.text)))));
  assert.equal(record.validationOnly,true);
  assert.equal(record.unchanged,true);
  assert.equal(record.rollbackVerified,false);
  assert.equal(record.deploymentEnabled,false);
  assert.deepEqual(record.profiles.map(r=>r.modules),profiles);
  for(const report of record.reports){
   assert.equal(report.filter(r=>r[1]==='ACCEPTED').length,{sni:55,tlsstack:9,tlsfix:8}[suite]);
  }
  for(const [i,row] of rows.entries())observations.set(row.text,record.reports.map(r=>r[i][1]));
 }
 let offered=0;
 for(const {id,text} of cases){
  const refused=observations.get(text).every(r=>['SYNTAX_REJECTED','INPUT_REJECTED','MCPD_REJECTED'].includes(r));
  for(const profile of profiles){
   const {base}=sniDraft(id,profile);
   const comparison=await serviceComparison(base,text,profile);
   assert.equal(Boolean(comparison),refused,id);
   if(!comparison)continue;
   assert.notEqual(comparison.text,text);
   assert.deepEqual(observations.get(comparison.text),['ACCEPTED','ACCEPTED'],id);
   if(/^(access|combined)-(standard|source|forward|inherit)$/.test(id)){
    assert.equal(comparison.text,text.replace('source modern type logout','source standard type logout'),id);
   }
   assert.equal(hash(comparison.text),comparison.sha256);
   assert.ok(comparison.advice&&!comparison.advice.includes('undefined'));
   const pair=text.includes('ltm virtual /Common/tls91_vip ')?stack.tlsstackPair:catalog.sniPair;
   assert.deepEqual(pair(text),[comparison.advice,comparison.text]);
   for(const key of ['eligible','rollbackVerified','deploymentEnabled'])assert.equal(comparison[key],false);
   offered++;
  }
 }
 assert.equal(offered,240);
 t.diagnostic(offered+' paired comparisons across two profiles');
});
