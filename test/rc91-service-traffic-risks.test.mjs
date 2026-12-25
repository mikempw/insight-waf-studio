// The pinned VE receipts cover configuration validation. Request projections
// below are local synthetic checks and cannot establish actual packet delivery.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {readReceipt} from '../scripts/rc91-review-baseline.mjs';
import {editInspector} from '../scripts/rc91-edit-replay.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';

const profiles=['asm,ltm','apm,ltm'];
const hash=text=>createHash('sha256').update(text).digest('hex');
const {inspect}=editInspector(false,'merge');
const portRisk='DNAT_PORT_MISMATCH',routeRisk='EGRESS_ROUTE_MISSING';
const tcp=JSON.stringify({source:'192.0.2.17',destination:'198.51.100.91',port:443,protocol:'tcp'});

function corpus(part){
  const record=readReceipt(part),rows=selectCases('rc88-full-asm-'+part);
  assert.deepEqual(rows,selectCases('rc88-full-apm-'+part));
  assert.deepEqual([record.part,record.version,record.build,record.unchanged,record.validationOnly,record.deploymentEnabled],
    [part,'17.5.1.6','0.0.25',true,true,false]);
  assert.deepEqual(record.profiles.map(p=>p.modules),profiles);
  assert.equal(hash(JSON.stringify(rows.map(r=>hash(r.text)))),record.inputs);
  return rows.map(({text},i)=>({text,part,i,label:part+' #'+i,observations:record.reports.map(p=>p[i])}));
}

function paired(row){
  assert.deepEqual(row.observations,[[0,'ACCEPTED'],[0,'ACCEPTED']],row.label);
}

function restored(tx,label){
  assert.deepEqual([tx.status,tx.forward_status,tx.native_verified,tx.rollback_gate.verified],
    ['PASS','PASS',false,true],label);
  assert.deepEqual([tx.generated_rollback.status,tx.generated_rollback.matches_baseline,
    tx.generated_rollback.native_verified],['PASS',true,false],label);
  assert.equal(tx.change_report.sha256.rollback,hash(tx.generated_rollback.script),label);
  if(tx.flow)assert.equal(tx.flow.rollback.matches_modeled_path,true,label);
}

function hazard(tx,code,label){
  const report=tx.change_report;
  assert.equal(report.decision,'BLOCK',label);
  const reasons=report.factors.filter(f=>f.code===code);
  assert.deepEqual(reasons.map(f=>f.points),[80],label);
  assert.ok(reasons[0].reason.trim(),label);
}

async function compare(row,profile,flow){
  paired(row);
  const label=row.label+' '+profile,base=modeledBaseline(profile);
  const plain=await inspect(base,row.text);
  const traced=await inspect(base,row.text,null,flow);
  restored(plain,label);
  restored(traced,label);
  assert.equal(traced.flow.after.outcome,'POOL',label);
  assert.equal(traced.generated_rollback.script,plain.generated_rollback.script,label);
  const replay=await inspect(base,row.text,plain.generated_rollback.script,flow);
  assert.deepEqual([replay.manual_rollback.status,replay.manual_rollback.matches_baseline,
    replay.rollback_gate.verified,replay.flow.rollback.matches_modeled_path],['PASS',true,true,true],label);
  return {label,plain,traced,replay};
}

test('retained :443 differs from both :8443 members on 218 paired observations, even without a request',async()=>{
  await prepareFull();
  const rows=[3,5,6].flatMap(corpus);
  const byText=new Map(rows.map(row=>[row.text,row]));
  const totals={3:0,5:0,6:0};
  let portOnly=0,bothFlags=0;
  for(const row of rows){
    if(!row.text.includes('translate-port disabled')||row.text.includes('ip-forward'))continue;
    if(row.part===5&&[163,167].includes(row.i)){
      assert.deepEqual(row.observations,[[1,'SYNTAX_REJECTED'],[1,'SYNTAX_REJECTED']]);
      continue;
    }
    const enabled=row.text.replace('translate-port disabled','translate-port enabled');
    // The one address-preserving example has no port-only comparison.
    // Its existing paired control explicitly changes both translation flags.
    const addressDisabled=row.text.includes('translate-address disabled');
    const corrected=byText.get(enabled.replace('translate-address disabled','translate-address enabled'));
    assert.ok(corrected,row.label);
    if(addressDisabled)assert.deepEqual([row.label,corrected.label],['3 #138','3 #137']);
    paired(corrected);
    for(const profile of profiles){
      const {label,plain,traced,replay}=await compare(row,profile,tcp);
      for(const tx of [plain,traced,replay])hazard(tx,portRisk,label);
      const dnat=traced.flow.after.dnat;
      assert.equal(traced.flow.review,true,label);
      assert.deepEqual([dnat.port_mode,dnat.native_verified,dnat.traffic_verified],['DISABLED',false,false],label);
      assert.deepEqual(dnat.members.map(m=>[m.configured_port,m.port]),[[8443,443],[8443,443]],label);
      totals[row.part]++;
      const control=await inspect(modeledBaseline(profile),corrected.text,null,tcp);
      restored(control,corrected.label);
      const mapped=control.flow.after.dnat;
      assert.deepEqual([mapped.port_mode,mapped.traffic_verified],['ENABLED',false]);
      assert.deepEqual(mapped.members.map(m=>m.port),[8443,8443]);
      assert.ok(!control.change_report.factors.some(f=>f.code===portRisk),corrected.label);
      assert.equal(control.change_report.decision,'READY_FOR_REVIEW',corrected.label);
      if(addressDisabled){
        assert.deepEqual([dnat.address_mode,mapped.address_mode],['DISABLED','ENABLED']);
        bothFlags++;
      }else portOnly++;
    }
  }
  assert.deepEqual(totals,{3:2,5:28,6:188});
  assert.deepEqual([portOnly,bothFlags],[216,2]);
});

// Each group contains HTTP and HTTPS, with a known routed control for each.
// The indices are frozen receipt positions. No modified proposal is attributed
// to an appliance. Only the local request is supplied to the worker.
for(const [part,source,destination,http,https,vlan,offset,both,partial] of [
  ['gateways','192.0.2.9','192.0.2.91',80,443,'/Common/gw91_outside',36,3,[4,5]],
  ['gatewaycustom','198.18.42.9','198.18.42.190',8181,9443,'/Common/svc91_outside',20,6,[7]],
  ['vsix','2001:db8:91::11','2001:db8:91::90',80,443,'/Common/vsix91_outside',48,17,[1,18,19]],
  ['vsixcustom','2001:db8:e11::11','2001:db8:e11::de',8181,9443,'/Common/edge91_outside',26,8,[1,9,10]]
]){
  test(part+' blocks one or two missing exported routes independently of modeled rollback',async()=>{
    await prepareFull();
    const rows=corpus(part);
    const counts=[0,0,0];
    for(const profile of profiles){
      for(const [start,port] of [[0,http],[offset,https]]){
        const flow=JSON.stringify({source,destination,port,protocol:'tcp',vlan});
        for(const i of [0,both,...partial]){
          const {plain,traced,replay,label}=await compare(rows[start+i],profile,flow);
          const egress=traced.flow.after.egress;
          assert.deepEqual([egress.native_verified,egress.reachability_verified,egress.traffic_verified],
            [false,false,false],label);
          const missing=i===0?0:i===both?2:1;
          counts[missing]++;
          assert.deepEqual(egress.members.map(m=>m.status).sort(),
            [['GATEWAY','GATEWAY'],['GATEWAY','NO_EXPORTED_ROUTE'],['NO_EXPORTED_ROUTE','NO_EXPORTED_ROUTE']][missing],label);
          if(missing){
            assert.equal(egress.status,'REVIEW',label);
            assert.equal(traced.flow.review,true,label);
            for(const tx of [plain,traced,replay])hazard(tx,routeRisk,label);
          }else{
            assert.equal(egress.status,'CONFIGURED',label);
            for(const tx of [plain,traced,replay])
              assert.ok(!tx.change_report.factors.some(f=>f.code===routeRisk),label);
            assert.equal(plain.change_report.decision,'REVIEW',label);
            assert.equal(traced.change_report.decision,'READY_FOR_REVIEW',label);
          }
        }
      }
    }
    assert.deepEqual(counts,[4,partial.length*4,4]);
  });
}
