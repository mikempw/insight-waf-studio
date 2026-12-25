import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {httpoptionsExamples} from '../public/rc91-httpoptions-examples.mjs';
import {httpchainsExamples} from '../public/rc91-httpchains-examples.mjs';
import {httpproxyExamples} from '../public/rc91-httpproxy-examples.mjs';
import {httpmoreExamples} from '../public/rc91-httpmore-examples.mjs';
import {httpOptionsDraft,httpOptionsForInputs,checkedHttpOptions,httpOptionsPair} from '../public/rc91-httpoptions-builder.mjs';
import {cookieForInputs} from '../public/rc91-cookieprofile-builder.mjs';
import {persistenceForText} from '../public/rc91-persistence-builder.mjs';
import {sourceMaskForInputs} from '../public/rc91-sourcemask-builder.mjs';
import {serviceComparison} from '../public/rc91-service-comparison.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {editInspector} from '../scripts/rc91-edit-replay.mjs';

const suites=[['httpoptions',httpoptionsExamples()],['httpchains',httpchainsExamples()],['httpproxy',httpproxyExamples()]];
const profiles=['asm,ltm','apm,ltm'],rows=suites.flatMap(([,controls])=>controls);
const sha=text=>createHash('sha256').update(text).digest('hex');
const marker='/Common/stick91_front';

test('all HTTP settings remain separate from persistence, cookie and source mask examples',()=>{
 assert.equal(rows.length,210);
 assert.equal(new Set(rows.map(row=>row.text)).size,rows.length);
 assert.equal(new Set(rows.map(row=>row.id)).size,rows.length);
 for(const profile of profiles)for(const {id,text,group} of rows){
  const base=modeledBaseline(profile),row=httpOptionsForInputs(base,text,profile);
  assert.deepEqual(row,httpOptionsDraft(id,profile));
  assert.ok(Object.isFrozen(row)&&Object.isFrozen(row.request));
  assert.equal(row.deploymentEnabled,false);
  assert.equal(cookieForInputs(base,text,profile),null);
  assert.equal(persistenceForText(text),null);
  assert.equal(sourceMaskForInputs(base,text,profile),null);
  assert.equal(row.request.port,group==='http'?80:443);
  assert.deepEqual(Object.keys(row.request).sort(),['destination','hostname','port','protocol','source','uri']);
  assert.ok(text.includes('destination /Common/'+row.request.destination+':'+row.request.port+' ip-protocol tcp '));
  assert.equal(httpOptionsForInputs(base+' ',text,profile),null);
  assert.equal(httpOptionsForInputs(base,text+' ',profile),null);
  assert.equal(httpOptionsForInputs(base,text,profiles.find(p=>p!==profile)),null);
 }
});

const config={status:'CONFIGURED',profile:marker,client_ssl:false,insert_xforwarded_for:true,accept_xff:false,
 oneconnect_transformations:true,proxy_type:'reverse',redirect_rewrite:'matching',request_chunking:'rechunk',
 response_chunking:'unchunk',headers_verified:false,traffic_verified:false,native_verified:false,
 reason:'Explicit HTTP profile settings.'};
const attached=['/Common/tcp',marker];
const validate=(patch,profiles=attached)=>checkedHttpOptions({profiles,http_options:{...config,...patch}});

test('reject profile mismatches, unrecognized values and inappropriate header or verification claims',()=>{
 assert.deepEqual(validate({}),config);
 assert.equal(validate({client_ssl:true},[...attached,'/Common/clientssl','/Common/oneconnect']).client_ssl,true);
 assert.equal(validate({client_ssl:true},[...attached,'/Common/clientssl','/Common/websecurity']).client_ssl,true);
 assert.throws(()=>validate({},[...attached,'/Common/websecurity']));
 assert.throws(()=>validate({client_ssl:true},[...attached,'/Common/clientssl','/Common/websecurity','/Common/oneconnect']));
 assert.equal(checkedHttpOptions({}),null);
 for(const key of ['traffic_verified','headers_verified','native_verified']){
  assert.throws(()=>validate({[key]:true}));
  assert.throws(()=>validate({[key]:undefined}));
 }
 for(const key of ['insert_xforwarded_for','accept_xff','oneconnect_transformations'])assert.throws(()=>validate({[key]:'enabled'}));
 for(const patch of [{status:'UNRESOLVED'},{profile:'/Common/tcp'},{profile:'/Common/other'},{client_ssl:true},
  {proxy_type:'other'},{redirect_rewrite:'external'},{request_chunking:'invalid'},{response_chunking:'invalid'},
  {header_value:'unexpected'},{request_headers:[]}])assert.throws(()=>validate(patch));
 for(const stack of [[marker],['/Common/tcp'],[...attached,marker],[...attached,'/Common/http'],[...attached,'/Common/clientssl']])
  assert.throws(()=>validate({},stack));
});

test('the WASM trace renders only explicit settings attached to a supported service',async()=>{
 const {inspect}=editInspector(false,'merge');
 for(const profile of profiles)for(const {id,group} of rows){
  const {base,text,request}=httpOptionsDraft(id,profile);
  const tx=await inspect(base,text,undefined,JSON.stringify(request));
  assert.equal(tx.native_verified,false);
  const c=checkedHttpOptions(tx.flow?.after);
  if(/-(default|unattached)$/.test(id))assert.equal(c,null,id);
  if(/-(configured|forward|reuse|side-all|off)$/.test(id))assert.equal(c?.status,'CONFIGURED',id);
  if(!c)continue;
  assert.equal(tx.flow.review,true,id);
  assert.equal(c.headers_verified,false);
  if(c.status==='CONFIGURED'){
   assert.equal(c.client_ssl,group!=='http',id);
   assert.equal(c.profile,marker);
   for(const key of ['insert_xforwarded_for','accept_xff','oneconnect_transformations','proxy_type','redirect_rewrite',
    'request_chunking','response_chunking']){
    const setting=key.replaceAll('_','-');
    const v=c[key];
    assert.equal(v!==null,text.includes(' '+setting+' '),id+' · '+key);
    if(v!==null)assert.ok(text.includes(' '+setting+' '+(typeof v==='boolean'?(v?'enabled':'disabled'):v)+' '),id);
   }
  }
 }
});

test('pasted shop examples compare the matching sibling without acquiring picker defaults',async()=>{
 const controls=httpmoreExamples();
 const receipt=JSON.parse(readFileSync('test/rc91-ve-matrix-httpmore.json','utf8'));
 assert.equal(receipt.inputs,sha(JSON.stringify(controls.map(row=>sha(row.text)))));
 for(const [i,row] of controls.entries()){
  const pair=httpOptionsPair(row.text);
  assert.equal(httpOptionsPair(row.text+' '),null);
  for(const report of receipt.reports)assert.equal(report[i][1]==='ACCEPTED',!row.fix,row.id);
  for(const profile of profiles){
   const base=modeledBaseline(profile);
   assert.equal(httpOptionsForInputs(base,row.text,profile),null);
   const comparison=await serviceComparison(base,row.text,profile);
   if(!row.fix){assert.equal(comparison,null);assert.equal(pair,null);continue}
   const target=controls.find(other=>other.id===row.fix);
   assert.equal(target.group,row.group);
   assert.equal(target.fix,null);
   assert.equal(comparison?.text,target.text,row.id);
   assert.deepEqual(pair,[comparison.advice,target.text]);
   assert.ok(!comparison.eligible&&!comparison.deploymentEnabled&&!comparison.rollbackVerified);
  }
 }
});

for(const [suite,controls] of suites)
test(suite+' compares refusals while keeping the same service and persistence mode',async()=>{
 const receipt=JSON.parse(readFileSync('test/rc91-ve-matrix-'+suite+'.json','utf8'));
 assert.equal(receipt.inputs,sha(JSON.stringify(controls.map(row=>sha(row.text)))));
 assert.deepEqual(receipt.profiles.map(p=>p.modules),profiles);
 assert.ok(receipt.validationOnly&&receipt.unchanged&&!receipt.deploymentEnabled&&!receipt.rollbackVerified);
 assert.ok(receipt.reports.every(report=>report.some(r=>r[1]==='ACCEPTED')&&report.some(r=>r[1]!=='ACCEPTED')));
 for(const [index,{id,group,mode,text}] of controls.entries()){
  const [a,b]=receipt.reports.map(report=>report[index][1]);
  assert.equal(a,b,id);
  assert.equal(httpOptionsPair(text+' '),null);
  const pair=httpOptionsPair(text);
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
   const fixed=httpOptionsForInputs(base,fix.text,profile);
   assert.equal(fixed.group,group);
   assert.equal(fixed.mode,mode);
   if(id.includes('-explicit')){
    assert.equal(fixed.id,id.replace(/-(?:absent|unused)$/,'')+'-linked');
    assert.match(fix.advice,/empty resolver/);
    assert.match(fix.advice,/access controls/);
    const modeled=['http','https'].includes(group)||group==='waf'&&profile==='asm,ltm'||
     group==='access'&&profile==='apm,ltm';
    assert.equal(fix.strict,modeled?'PASS':'REVIEW',id);
    assert.ok(fixed.text.includes('proxy-type explicit explicit-proxy { dns-resolver /Common/stick91_resolver }'));
   }
   if(id.endsWith('-transparent'))assert.match(fix.advice,/transparent to reverse/);
   assert.deepEqual(pair,[fix.advice,fix.text]);
   const [other,target]=suites.find(([,set])=>set.some(row=>row.id===fixed.id));
   const paired=other===suite?receipt:JSON.parse(readFileSync('test/rc91-ve-matrix-'+other+'.json','utf8'));
   assert.equal(paired.inputs,sha(JSON.stringify(target.map(row=>sha(row.text)))));
   for(const report of paired.reports)assert.equal(report[target.findIndex(row=>row.id===fixed.id)][1],'ACCEPTED');
  }
 }
});
