import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {runInNewContext} from 'node:vm';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {settingsRows} from '../public/rc88-settings-draft.mjs';
import {settingGuidance} from '../public/verification.mjs';

// Mirror a file import. No inferred lab profile or implicit release override.
const worker={atob,TextEncoder,TextDecoder,postMessage:r=>worker.result=structuredClone(r)};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),worker);
const version='#TMSH-VERSION: 17.5.1.6\n';
const lab=modeledBaseline('asm,ltm'),base=version+lab;
const settings=settingsRows.filter(r=>r.modules==='asm,ltm');
const ntp=settings.find(r=>r.kind==='ntp');
const extra='ltm node /Common/customer { address 192.0.2.5 }\n';
async function inspect(base,change){
  worker.result=null;
  await worker.onmessage({data:{mode:1,base,change,target:'',network:'',strict:true}});
  const tx=worker.result;
  assert.equal(tx.mode,'merge');
  assert.equal(tx.native_verified,false);
  const before=structuredClone(tx);
  const guidance=settingGuidance(tx);
  assert.deepEqual(tx,before);
  return {tx,guidance};
}

test('missing stanzas and incomplete readback keep the hold and never borrow effective defaults',async()=>{
  for(const row of settings){
    for(const existing of ['',row.name+' { }\n']){
      const {tx,guidance}=await inspect(base+existing,row.change);
      assert.equal(tx.change_report.decision,'BLOCK');
      assert.equal(tx.rollback_gate.verified,false);
      assert.equal(guidance.title,existing?'Check the original setting':'Setting absent from the file');
      assert.match(guidance.detail,/Never substitute lab values/);
      if(!existing)assert.match(guidance.detail,/effective default/);
      if(row.kind==='sslo'){
        assert.match(guidance.rollback,/Do not infer a disable command/);
        assert.match(guidance.detail,/full recovery/);
      }else{
        assert.match(guidance.detail,/excerpt cannot clear the full file/);
        assert.match(guidance.rollback,/explicit prior setting/);
      }
      if(!existing&&['sslo','analytics'].includes(row.kind))
        assert.ok(tx.findings.some(f=>f.code==='FIRST_USE_RESIDUE'));
    }
  }
});

test('no-op explains omission without implying rollback or enabling first provisioning',async()=>{
  for(const row of settings){
    const {tx,guidance}=await inspect(base+row.change,row.change);
    assert.equal(tx.rollback_gate.status,'NO_CHANGE');
    assert.equal(tx.rollback_gate.verified,false);
    assert.equal(tx.generated_rollback.script,undefined);
    assert.match(guidance.detail,/omit this setting/);
    assert.match(guidance.rollback,/No rollback commands were verified/);
    if(row.kind==='sslo')assert.match(guidance.detail,/Do not disable/);
    tx.change_report.net_changes=1;
    assert.equal(settingGuidance(tx),null);
  }
});

test('explicit prior settings restore only on a supported local excerpt, with release and complete fields',async()=>{
  const fields={ntp:/servers list/,schedule:/schedule status/,analytics:/offbox-protocol, offbox-tcp-addresses and offbox-tcp-port/};
  for(const row of settings.filter(r=>r.prior)){
    for(const modules of ['asm,ltm','apm,ltm']){
      const {tx,guidance}=await inspect(version+modeledBaseline(modules)+row.prior,row.change);
      assert.equal(tx.rollback_gate.verified,true);
      assert.match(guidance.detail,fields[row.kind]);
      assert.match(guidance.detail,/only that excerpt/);
      assert.equal(guidance.rollback,undefined);
      tx.generated_rollback.matches_baseline=false;
      assert.equal(settingGuidance(tx),null);
    }
    for(const original of [lab+row.prior,base+row.prior+extra]){
      const {tx,guidance}=await inspect(original,row.change);
      assert.equal(tx.change_report.decision,'BLOCK');
      assert.match(guidance.detail,fields[row.kind]);
      assert.equal(guidance.detail.includes('version header from the original device export'),!tx.target_version);
      assert.doesNotMatch(guidance.detail,/customer|192\.0\.2|example\.invalid/);
    }
  }
});

test('other object types, multiple changes, non-strict and transaction checks receive no singleton advice',async()=>{
  for(const change of [extra,extra+ntp.change])
    assert.equal((await inspect(base,change)).guidance,null);
  const {tx}=await inspect(base,ntp.change);
  for(const fields of [{strict:false},{mode:'transaction'},{native_verified:true},{status:'FAIL'}])
    assert.equal(settingGuidance({...tx,...fields}),null);
});
