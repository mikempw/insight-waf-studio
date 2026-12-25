import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {checkPriorReceipt} from './rc91-prior-trial.mjs';
import {checkDnatReceipt} from './rc91-protocol-trial.mjs';

for(const [suite,validate] of [['prior',checkPriorReceipt],['dnat',checkDnatReceipt]]){
  test(suite+' discard recheck reproduces both VE receipts without granting deployment',()=>{
    function read(suffix){
      const url=new URL('./rc91-ve-'+suite+suffix+'.json',import.meta.url);
      const {started,finished,evidence,...scope}=validate(JSON.parse(readFileSync(url,'utf8')));
      return {started,finished,evidence,scope};
    }
    const original=read(''),repeat=read('-recheck');
    assert.ok(repeat.started>original.finished);
    assert.notEqual(repeat.evidence,original.evidence);
    assert.deepEqual(repeat.scope,original.scope);
    assert.equal(repeat.scope.unchanged,true);
    assert.equal(repeat.scope.deploymentEnabled,false);
    assert.equal(repeat.scope.rollbackVerified,false);
    for(const report of repeat.scope.reports){
      if(suite==='prior')assert.equal(report.accepted.length,9);
      else {
        assert.equal(report.filter(([,status])=>status==='ACCEPTED').length,34);
        assert.equal(report.filter(([,status,code])=>status==='MCPD_REJECTED'&&code==='01020036:3').length,2);
        assert.equal(report.filter(([,status,code])=>status==='UNCLASSIFIED'&&code==='5:SYNTAX').length,12);
      }
    }
  });
}
