import {test} from 'node:test';
import assert from 'node:assert/strict';
import {assess,inventory,mappingFile,propose} from '../public/coverage.mjs';
import {documentOf} from '../public/document.mjs';
import {allowed} from '../access.mjs';

const cve='CVE-2025-12345',signatureId=200000001,id=String(signatureId);
const mapping={signatureId,cve,source:'https://my.f5.com/manage/s/article/K123',reviewedAt:'2025-02-15'};
const file=(...mappings)=>mappingFile({version:1,mappings});
const sig={signatureId,id:'s_1',revision:3,isUserDefined:false};
const policy={name:'orders',enforcementMode:'blocking','blocking-settings':{violations:[{name:'VIOL_ATTACK_SIGNATURE',block:true}]}};
const rule={signatureId,enabled:true,inPolicy:'true',performStaging:false,block:true};
const report=(changes={},overrides={})=>{
  const inv=inventory([cve]);
  inv.catalog({...sig,cve});inv.policy({...rule,...changes});
  return {...inv.finish(),active:true,pending:false,mode:'blocking',...overrides};
};
const status=(r,base=policy,draft=base)=>assess(r,base,draft).get(cve)[0];

test('reviewed mappings require bounded exact IDs, real dates, F5 sources and administrator access',()=>{
  assert.equal(file(mapping)[0].signatureId,id);
  for(const bad of [{signatureId:'2e3'},{signatureId:4294967296},{signatureId:['1']},{cve:cve+' typo'},
    {source:'https://my.f5.com.example.test/'},{reviewedAt:'2025-02-31'},{reviewedAt:'9999-01-01'}])
    assert.throws(()=>file({...mapping,...bad}));
  assert.throws(()=>file(mapping,mapping));assert.throws(()=>file());
  for(const role of ['admin','operator','analyst','auditor']){
    assert.equal(allowed(role,'cve/mappings'),role==='admin');
    assert.equal(allowed(role,'bigip/coverage'),role!=='auditor');
  }
});
test('joins exact CVE references and local signature links only, discards names and raw metadata',()=>{
  const inv=inventory([cve]);
  inv.catalog({...sig,references:[{type:'CVE',value:'2025-12345'},cve,'CVE-2025-54321'],name:'private'});
  inv.catalog({signatureId:2,cveIds:['https://nvd.nist.gov/vuln/detail/'+cve]});
  inv.catalog({signatureId:3,name:cve,description:cve,references:['x '+cve,cve+'0','https://example.test/'+cve,{type:'other',value:cve}]});
  inv.policy({...rule,signatureReference:{link:'https://localhost/mgmt/tm/asm/signatures/s_1?ver=17.1'}});
  const out=inv.finish();
  assert.equal(out.withReferences,3);assert.deepEqual(out.matches.map(x=>x.id),[id,'2']);
  assert.equal(out.matches[0].rule.inPolicy,true);
  assert(!/54321|private|localhost/.test(JSON.stringify(out)));
  assert.throws(()=>inv.catalog(sig));assert.throws(()=>inv.policy(rule));
  assert.throws(()=>inv.policy({signatureId:2,signature:{id:'s_1'}}));
  assert.throws(()=>inv.policy({signatureId:2,signatureReference:{link:'https://example.test/mgmt/tm/asm/signatures/s_1'}}));
});
test('missing installation and policy membership differ from offline or incomplete evidence',()=>{
  const inv=inventory([cve],file(mapping));
  assert.throws(()=>inv.finish());
  assert.equal(status({...inv.finishOffline(),mode:'blocking',offline:true}).state,'unknown');
  inv.catalog({signatureId:2});assert.equal(status({...inv.finish(),mode:'blocking'}).state,'missing');
  inv.catalog(sig);assert.equal(status({...inv.finish(),mode:'blocking'}).state,'membership');
  for(const [patch,expected] of [[{enabled:false},'disabled'],[{performStaging:true},'staging'],[{block:false},'monitor'],
    [{inPolicy:false},'membership'],[{block:undefined},'unknown'],[{},'configured']])
    assert.equal(status(report(patch)).state,expected);
  for(const change of [{pending:true},{active:null}])assert.equal(status(report({},change)).state,'review');
  assert.equal(status(report(),{...policy,'blocking-settings':{}}).state,'review');
  assert.equal(status(report(),{...policy,signatures:[{signatureId,enabled:false}]}).state,'unknown');
  assert.deepEqual(status(report({enabled:false,inPolicy:undefined})).changes,{});
  assert.deepEqual(status(report({enabled:false},{pending:true})).changes,{});
  assert.equal(status(report(),policy,{...policy,signatures:[{signatureId,block:false}]}).state,'review');
  assert.deepEqual(status(report({enabled:false}),policy,{...policy,enforcementMode:'transparent'}).changes,{});
});
test('preview changes one explicit draft override and preserves unrelated and original data',()=>{
  const doc=p=>documentOf(JSON.stringify({policy:p,extra:{saved:true}}));
  const base=doc({...policy,signatures:[{signatureId,enabled:false,alarm:true},{signatureId:2,learn:true}]});
  const changes={enabled:true,performStaging:false,block:true};
  assert.deepEqual(status(report({enabled:false}),base.policy).changes,changes);
  const next=propose(base,id);
  assert.deepEqual(JSON.parse(next.raw).policy.signatures,[{signatureId,alarm:true,...changes},{signatureId:2,learn:true}]);
  assert.equal(base.policy.signatures[0].enabled,false);assert(next.root.extra.saved);
  assert.deepEqual(JSON.parse(propose(doc(policy),id).raw).policy.signatures,[{signatureId,...changes}]);
  assert.equal(propose(next,id),next);
  for(const signatures of [[rule,rule],[{$ref:'indirect'}],[{...rule,inPolicy:'false'}],{external:true}])
    assert.throws(()=>propose(doc({...policy,signatures}),id));
  assert.throws(()=>propose(doc({...policy,enforcementMode:'transparent'}),id));
});
