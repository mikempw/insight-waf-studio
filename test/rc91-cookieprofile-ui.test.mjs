import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {cookieprofileExamples} from '../public/rc91-cookieprofile-examples.mjs';
import {cookieDraft,cookieOptions,cookieForInputs,cookieSettings,cookiePair} from '../public/rc91-cookieprofile-builder.mjs';
import {persistenceForText} from '../public/rc91-persistence-builder.mjs';
import {sourceMaskForInputs} from '../public/rc91-sourcemask-builder.mjs';
import {serviceComparison} from '../public/rc91-service-comparison.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {editInspector} from '../scripts/rc91-edit-replay.mjs';

const profiles=['asm,ltm','apm,ltm'],rows=cookieprofileExamples();
const sha=text=>createHash('sha256').update(text).digest('hex');
const marker='/Common/stick91_browser';

test('all cookie examples are distinct from attachment and source mask modes',()=>{
 assert.equal(rows.length,96);
 assert.deepEqual([...cookieOptions('http'),...cookieOptions('https')],rows);
 assert.deepEqual(cookieOptions('tcp'),[]);
 assert.equal(new Set(rows.map(row=>row.text)).size,rows.length);
 assert.equal(new Set(rows.map(row=>row.id)).size,rows.length);
 for(const profile of profiles)for(const {id,text,group} of rows){
  const base=modeledBaseline(profile),row=cookieForInputs(base,text,profile);
  assert.deepEqual(row,cookieDraft(id,profile));
  assert.ok(Object.isFrozen(row)&&Object.isFrozen(row.request));
  assert.equal(row.deploymentEnabled,false);
  assert.equal(persistenceForText(text),null);
  assert.equal(sourceMaskForInputs(base,text,profile),null);
  assert.equal(row.request.port,group==='https'?443:80);
  assert.deepEqual(Object.keys(row.request).sort(),['destination','hostname','port','protocol','source','uri']);
  assert.ok(text.includes('destination /Common/'+row.request.destination+':'+row.request.port+' ip-protocol tcp '));
  assert.equal(cookieForInputs(base+' ',text,profile),null);
  assert.equal(cookieForInputs(base,text+' ',profile),null);
  assert.equal(cookieForInputs(base,text,profiles.find(p=>p!==profile)),null);
 }
});

const config={status:'CONFIGURED',profile:marker,method:'insert',action:'INSERT',client_ssl:false,cookie_name:'ShopRoute',
 secure:true,httponly:true,mirror:null,hash_offset:null,hash_length:null,
 reason:'Configured settings only.',traffic_verified:false,persistence_verified:false,native_verified:false,cookie_verified:false};
const baseTrace={profiles:['/Common/tcp','/Common/http'],persistence:[marker],default_persistence:marker,fallback_persistence:null};
const inspect=fields=>cookieSettings({...baseTrace,cookie_persistence:{...config,...fields}});

test('withhold malformed actions, mismatched profile context and unearned verification flags',()=>{
 assert.deepEqual(inspect({}),config);
 assert.equal(inspect({method:'hash',action:'HASH',hash_offset:65535,hash_length:65535}).hash_length,65535);
 assert.equal(inspect({cookie_name:'X'.repeat(63)}).cookie_name.length,63);
 assert.throws(()=>inspect({cookie_name:'X'.repeat(64)}));
 assert.throws(()=>inspect({method:'hash',action:'HASH',hash_offset:65536}));
 assert.throws(()=>inspect({method:'hash',action:'HASH',hash_length:65536}));
 assert.equal(cookieSettings(baseTrace),null);
 for(const flag of ['traffic_verified','cookie_verified','persistence_verified','native_verified']){
  assert.throws(()=>inspect({[flag]:true}));
  assert.throws(()=>inspect({[flag]:undefined}));
 }
 for(const patch of [{method:'rewrite'},{action:'HASH'},{method:'replace'},{client_ssl:true},{profile:'/Common/other'},
  {profile:null},{secure:'enabled'},{httponly:0},{mirror:1},{cookie_name:'bad name'},{cookie_name:'a=b'},
  {hash_offset:-1},{hash_length:4294967296},{status:'UNRESOLVED'},{hash_length:1},{mirror:true},
  {cookie_name:'none'},{method:'hash',action:'HASH',cookie_name:null},{cookie_value:null}])assert.throws(()=>inspect(patch));
 for(const patch of [{persistence:[]},{default_persistence:null},{profiles:['/Common/tcp']},{fallback_persistence:marker}])
  assert.throws(()=>cookieSettings({...baseTrace,...patch,cookie_persistence:config}));
});

test('the local worker projects configured methods without taking request cookies or resolving real clients',async()=>{
 const {inspect}=editInspector(false,'merge');
 for(const profile of profiles)for(const {id,group} of rows){
  const {text,request,base}=cookieDraft(id,profile);
  const tx=await inspect(base,text,undefined,JSON.stringify(request));
  const trace=tx.flow?.after;
  assert.equal(tx.native_verified,false);
  const c=cookieSettings(trace);
  if(/-(insert|rewrite|passive|hash)$/.test(id)){
   assert.equal(c?.status,'CONFIGURED',id);
   assert.equal(c.method,id.slice(group.length+1));
   assert.equal(c.cookie_name,'ShopRoute');
  }
  if(!c)continue;
  assert.equal(c.cookie_verified,false);
  assert.ok(!Object.hasOwn(c,'cookie_value'));
  if(c.status==='CONFIGURED'){
   assert.equal(c.client_ssl,group==='https',id);
   assert.equal(c.profile,marker);
   assert.ok(text.includes(' method '+c.method+' '));
   if(c.cookie_name)assert.ok(text.includes(' cookie-name '+c.cookie_name+' '));
  }
 }
});

test('rejected controls have paired comparisons with the same HTTP or HTTPS listener',async()=>{
 const receipt=JSON.parse(readFileSync('test/rc91-ve-matrix-cookieprofile.json','utf8'));
 assert.equal(receipt.inputs,sha(JSON.stringify(rows.map(row=>sha(row.text)))));
 assert.deepEqual(receipt.profiles.map(p=>p.modules),profiles);
 assert.ok(receipt.validationOnly&&receipt.unchanged&&!receipt.deploymentEnabled&&!receipt.rollbackVerified);
 for(const report of receipt.reports)assert.equal(report.filter(r=>r[1]==='ACCEPTED').length,52);
 for(const [index,{id,group,text}] of rows.entries()){
  const [a,b]=receipt.reports.map(report=>report[index][1]);
  assert.equal(a,b,id);
  assert.equal(cookiePair(text+' '),null);
  const pair=cookiePair(text);
  assert.equal(Boolean(pair),a!=='ACCEPTED',id);
  for(const profile of profiles){
   const base=modeledBaseline(profile);
   const fix=await serviceComparison(base,text,profile);
   assert.equal(await serviceComparison(base+'\n',text,profile),null);
   assert.equal(await serviceComparison(base,text+' ',profile),null);
   if(a==='ACCEPTED'){assert.equal(fix,null,id);continue}
   assert.ok(['INPUT_REJECTED','MCPD_REJECTED','SYNTAX_REJECTED'].includes(a));
   assert.ok(fix,id);
   assert.equal(fix.sha256,sha(fix.text));
   assert.ok(!fix.deploymentEnabled&&!fix.rollbackVerified&&!fix.eligible);
   assert.ok(fix.advice);
   const fixed=cookieForInputs(base,fix.text,profile);
   assert.equal(fixed.group,group);
   assert.deepEqual(pair,[fix.advice,fix.text]);
   const method=text.match(/ method (\w+) /)?.[1];
   if(method!=='replace')assert.ok(fixed.text.includes(' method '+method+' '));
   for(const report of receipt.reports)assert.equal(report[rows.findIndex(row=>row.id===fixed.id)][1],'ACCEPTED');
  }
 }
});
