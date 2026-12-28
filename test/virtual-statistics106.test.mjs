// Synthetic raw counters only. This suite cannot invoke a transport.
import assert from 'node:assert/strict';
import test from 'node:test';
import {virtualStatisticsCommand,parseVirtualStatistics,compareVirtualStatistics} from '../lib/virtual-statistics106.mjs';

const epoch='c'.repeat(64);
function listing(requests='40',connections='80',current='0'){
 return ['ltm virtual /Common/qa_vip {',
  '    clientside.cur-conns '+current,
  '    clientside.tot-conns '+connections,
  '    status.status-reason Synthetic lab only',
  '    tot-requests '+requests,'}',''].join('\n');
}
const read=(...args)=>parseVirtualStatistics(listing(...args));
const options={before:read(),after:read('56','96'),samples:'A'.repeat(16),beforeEpoch:epoch,afterEpoch:epoch};
const compare=patch=>compareVirtualStatistics({...options,...patch});

test('one read-only virtual scope, one object, complete raw counters and no leaked output',()=>{
 assert.equal(virtualStatisticsCommand,'tmsh -q show ltm virtual /Common/qa_vip raw field-fmt');
 const raw=listing(),expected={virtual:'/Common/qa_vip',requests:'40',connections:'80',current:'0'};
 assert.deepEqual(parseVirtualStatistics(raw.replaceAll('\n','\r\n')),expected);
 for(const text of ['',raw+raw,raw+'diagnostic',raw.slice(0,-2),raw.replace('qa_vip','qa_other'),
   raw.replace('Common','Other'),raw.replace('    tot-requests 40','    name /Common/other\n    tot-requests 40'),
   raw.replace('client','server'),raw.replace('    tot-requests 40','    tot-requests 40\n    tot-requests 40'),
   raw.replace('tot-requests','client-requests'),raw.replace('40','40\nshadow { }'),raw.replace('40','40\0'),
   ' '.repeat(65536)+raw]){
  assert.throws(()=>parseVirtualStatistics(text),{message:'VIRTUAL_STATISTICS'});
 }
 for(const bad of ['18446744073709551616','-1','10k','4.0','4e3','4,000','+40','0040','0x28','NaN','Infinity','40 40']){
  assert.throws(()=>read(bad));
  assert.throws(()=>read('40',bad));
  assert.throws(()=>read('40','80',bad));
 }
});

test('large distinct uint64 counters are compared exactly without turning the result into deployment evidence',()=>{
 const before=read('18446744073709551599','9007199254740993');
 const after=read('18446744073709551615','9007199254741009');
 const result=compare({before,after});
 assert.deepEqual(result,{status:'MATCH',virtual:'/Common/qa_vip',requestDelta:'16',connectionDelta:'16',
  findings:[],clientFailures:0,unexpectedOrigins:0,readOnly:true,productionApproved:false,deploymentEnabled:false});
 assert.equal(compare({expected:'B',samples:'B'.repeat(16)}).status,'MATCH');
 assert.deepEqual(JSON.parse(JSON.stringify(result)),result);
});

test('separate observation failures, wrong origins, unmatched requests, open clients and connection drift',()=>{
 for(const [patch,reason] of [
  [{samples:'?'+'A'.repeat(15)},'CLIENT_FAILURE'],
  [{samples:'B'+'A'.repeat(15)},'UNEXPECTED_ORIGIN'],
  [{after:read('55','96')},'REQUEST_COUNT'],
  [{after:read('57','96')},'REQUEST_COUNT'],
  [{after:read('56','95')},'CONNECTION_COUNT'],
  [{after:read('56','97')},'CONNECTION_COUNT'],
  [{before:read('40','80','1')},'OPEN_CONNECTIONS'],
  [{after:read('56','96','1')},'OPEN_CONNECTIONS']
 ]){
  const r=compare(patch);
  assert.equal(r.status,'HOLD');
  assert.deepEqual(r.findings,[reason]);
  assert.equal(r.clientFailures,Number(reason==='CLIENT_FAILURE'));
  assert.equal(r.unexpectedOrigins,Number(reason==='UNEXPECTED_ORIGIN'));
 }
});

test('no deltas span a reboot or a reset; missing identity and incomplete samples fail closed',()=>{
 for(const [patch,reason] of [[{afterEpoch:'d'.repeat(64)},'EPOCH_CHANGE'],
   [{after:read('0','96')},'COUNTER_DECREASE'],[{after:read('56','0')},'COUNTER_DECREASE']]){
  const result=compare(patch);
  assert.equal(result.status,'HOLD');
  assert.deepEqual(result.findings,[reason]);
  assert.equal(result.requestDelta,null);
  assert.equal(result.connectionDelta,null);
 }
 for(const patch of [{beforeEpoch:null},{afterEpoch:''},{afterEpoch:1},{samples:'A'.repeat(15)},
   {samples:'A'.repeat(17)},{expected:'?'},{samples:'-'.repeat(16)},{samples:['A'.repeat(16)]},
   {before:{...read(),virtual:'/Common/other'}},{before:{...read(),current:'81'}},
   {after:{...read(),requests:56}},{after:{...read(),arbitrary:true}}]){
  assert.throws(()=>compare(patch));
 }
});

test('the paired control needs both 16-sample batches and one matching 32-delta interval',()=>{
 const projected=total=>parseVirtualStatistics(listing(total,total).replace('/Common/qa_vip','qa_vip'));
 const plain='A'.repeat(16),traced=plain;
 const pair={before:projected('0'),after:projected('32'),samples:{plain,traced}};
 const result=compare(pair);
 assert.equal(result.status,'MATCH');
 assert.equal(result.requestDelta,'32');
 assert.equal(result.connectionDelta,'32');
 assert.equal(compare({...pair,before:read('80','40'),after:read('112','72')}).status,'MATCH');
 assert.deepEqual(compare({...pair,samples:plain}).findings,['REQUEST_COUNT','CONNECTION_COUNT']);
 for(const samples of [{plain},{traced},{plain,traced,extra:plain},{plain,traced:null},plain+traced,
    [plain,traced],{plain:plain.slice(1),traced:traced+'A'}]){
  assert.throws(()=>compare({...pair,samples}),{message:'STATISTICS_SAMPLES'});
 }
 for(const half of ['plain','traced']){
  const bad=compare({...pair,samples:{plain,traced,[half]:'?B'+plain.slice(2)}});
  assert.equal(bad.status,'HOLD');
  assert.deepEqual(bad.findings,['CLIENT_FAILURE','UNEXPECTED_ORIGIN']);
  assert.equal(bad.clientFailures,1);
  assert.equal(bad.unexpectedOrigins,1);
 }
 for(const [patch,reason] of [[{after:read('31','32')},'REQUEST_COUNT'],
   [{after:read('32','33')},'CONNECTION_COUNT'],[{before:read('40','40')},'COUNTER_DECREASE'],
   [{afterEpoch:'e'.repeat(64)},'EPOCH_CHANGE']]){
  const hold=compare({...pair,...patch});
  assert.equal(hold.status,'HOLD');
  assert.deepEqual(hold.findings,[reason]);
  if(patch.before||patch.afterEpoch){
   assert.equal(hold.requestDelta,null);
   assert.equal(hold.connectionDelta,null);
  }
 }
});
