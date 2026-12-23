import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {assertSamples,program} from './rc49-service.mjs';
import {spawnSync} from 'node:child_process';
test('service probes require two consecutive fresh complete rounds from the expected origin',()=>{
 for(const phase of ['BEFORE','CHANGED','REVERTED']){
  const good=(phase==='CHANGED'?'B':'A').repeat(8);
  const wrong=(phase==='CHANGED'?'A':'B').repeat(8);
  assertSamples(phase,[wrong,'????????',good,good]);
  for(const sample of [[],[good],[good,wrong],[wrong,good],[good,good.slice(1)],['unexpected',good,good]]){
   assert.throws(()=>assertSamples(phase,sample));
  }
 }
 assert.throws(()=>assertSamples('OTHER',['AAAAAAAA','AAAAAAAA']));
});

test('fixed dual-network rehearsal binds exact pool delta and requires probes around inverse',()=>{
 const script=program();
 if(process.platform==='linux')assert.equal(spawnSync('/bin/bash',['-n'],{input:script}).status,0);
 assert.ok(script.includes('qa_backend_b:8443 { priority-group 5 }'));
 assert.ok(script.includes('qa_backend_b:8443 { priority-group 15 }'));
 const order=['batch "${create[@]}"','trap cleanup EXIT','probe BEFORE','batch "$change" "$undo"',
  'tmsh -q -c "$change"', 'normalized=$(tmsh','probe CHANGED','batch "$undo" && same "$new"',
  'tmsh -q -c "$undo" && same "$old" || exit 93','probe REVERTED'];
 let i=0;
 for(const marker of order){
  assert.ok(script.indexOf(marker,i)>=i,marker);
  i=script.indexOf(marker,i)+marker.length;
 }
});

test('shell restores every created prefix and handles a failed probe without granting credit',{skip:process.platform!=='linux'},()=>{
 const mock=readFileSync(new URL('./rc49-mock.sh',import.meta.url),'utf8').replaceAll('\r\n','\n');
 const s=program(),script=mock+'\n'+s.slice(s.indexOf('create=('));
 const run=(fail,acks,status)=>{
  const r=spawnSync('/bin/bash',['-c','fail_at='+fail+'\n'+script],{input:acks,encoding:'utf8'});
  assert.equal(r.status,status,r.stderr);
  assert.match(r.stdout,/RESTORED\n$/);
 };
 for(let i=0;i<8;i++)run(i,'',84);
 run(9,'',86);
 run(9,'BEFORE-OK\n',91);
 run(9,'BEFORE-OK\nCHANGED-OK\n',94);
 run(9,'BEFORE-OK\nCHANGED-OK\nREVERTED-OK\n',0);
 run(9,'BEFORE-OK\nCHANGED-FAILED\nREVERTED-OK\n',0);
});

test('live observations retain convergence samples and distinguish failed applications',()=>{
 const rows=JSON.parse(readFileSync(new URL('./rc49-traffic.json',import.meta.url)));
 assert.deepEqual(rows.map(r=>r.outcome),['REHEARSED','RECOVERED_HTTP_503']);
 for(const row of rows){
  assert.equal(row.build,'17.5.1.6/0.0.25');
  assert.equal(row.modules,'asm,ltm');
  assert.equal(row.restored,true);
  assert.equal(row.productionApproved,false);
  assert.deepEqual(row.origins,['AB']);
  assertSamples('BEFORE',row.samples.BEFORE);
  assertSamples('REVERTED',row.samples.REVERTED);
  if(row.outcome==='REHEARSED')assertSamples('CHANGED',row.samples.CHANGED);
  else assert.deepEqual(row.samples.CHANGED,['XXXXXXXX','XXXXXXXX']);
 }
});

test('the bundled worker derives the inverse used by the live priority rehearsal',async()=>{
 const {runInNewContext}=await import('node:vm');
 const worker={TextEncoder,TextDecoder,atob,postMessage:r=>worker.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),worker);
 const base=`ltm node Common/qa_backend_a {
    address 198.18.78.4
}
ltm node Common/qa_backend_b {
    address 198.18.78.5
}
ltm pool Common/qa_origin {
    members {
        Common/qa_backend_a:pcsync-https {
            address 198.18.78.4
            priority-group 10
            session monitor-enabled
            state up
        }
        Common/qa_backend_b:pcsync-https {
            address 198.18.78.5
            priority-group 5
            session monitor-enabled
            state up
        }
    }
    min-active-members 1
    monitor Common/http
}
`;
 const script=program();
 const [,change,undo]=script.match(/change='(modify ltm pool [^']+)'\nundo='(modify ltm pool [^']+)'/);
 await worker.onmessage({data:{mode:7,strict:true,base,change,target:'17.5.1.6',network:''}});
 assert.equal(worker.result.rollback_gate.verified,true);
 assert.equal(worker.result.generated_rollback.script,undo+'\n');
 assert.equal(worker.result.generated_rollback.native_verified,false);
});
