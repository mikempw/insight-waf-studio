import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {settingsRows,settingsDraft} from '../public/rc88-settings-draft.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {editInspector} from '../scripts/rc91-edit-replay.mjs';

const {inspect}=editInspector(false,'merge');
const analytics=settingsRows.find(row=>row.kind==='analytics');
const ntp=settingsRows.find(row=>row.kind==='ntp');
const schedule=settingsRows.find(row=>row.kind==='schedule');
const fields=['offbox-protocol none','offbox-tcp-addresses none','offbox-tcp-port 0'];
const listing=order=>'analytics global-settings {\n  '+order.map(i=>fields[i]).join('\n  ')+'\n}\n';
const hash=text=>createHash('sha256').update(text).digest('hex');

function blocked(result){
 assert.equal(result.status,'BLOCKED');
 assert.equal(result.inverse,'');
 assert.equal(result.proposal,'');
 for(const key of ['rollbackVerified','nativeVerified','eligible','deploymentEnabled'])assert.equal(result[key],false);
}

async function replay(data){
 const undo=data.mode===9?data.target.slice('17.5.1.6\n'.length):undefined;
 return inspect(data.base,data.change,undo);
}

test('explicit readback permutations and exact companions keep one update and the original snapshot through both replays',async()=>{
 for(const order of [[0,1,2],[0,2,1],[1,0,2],[1,2,0],[2,0,1],[2,1,0]]){
  for(const row of settingsRows.filter(r=>r.kind!=='sslo')){
   const lab='#TMSH-VERSION: 17.5.1.6\n'+modeledBaseline(row.modules);
   const full=ntp.prior+listing(order)+schedule.prior;
   for(const settings of row===analytics?[listing(order),full]:[full]){
    const base=(lab+settings).replaceAll('\n','\r\n');
    const calls=[];
    const result=await settingsDraft(row.id,base,async data=>{
     calls.push({mode:data.mode,base:data.base,change:data.change});
     return replay(data);
    });
    assert.equal(result.status,'PASS',row.id);
    assert.deepEqual(calls,[1,9].map(mode=>({mode,base,change:row.change})));
    assert.equal(result.baseline,hash(base));
    assert.equal(result.proposal,row.change);
    assert.equal(result.inverse,'modify '+row.name+' '+row.prior.split(' { ')[1].split(' }')[0]+'\n');
    assert.equal(result.rollbackVerified,true);
    for(const key of ['nativeVerified','eligible','deploymentEnabled'])assert.equal(result[key],false);
   }
  }
 }
});

test('incomplete, ambiguous or unknown companions cannot supply a missing prior',async()=>{
 const lab=modeledBaseline(analytics.modules);
 const good=listing([2,0,1]);
 const reject=()=>assert.fail('unsupported readback reached worker');
 let calls=0;
 const capture=()=>{calls++;return reject()};
 for(const wrong of [
  '', 'analytics global-settings { }\n', listing([0,1]),listing([2,1,1]),listing([0,2,0,1]),
  good.replace('port 0','port 514'),good.replace('protocol none','protocol tcp'),
  good.replace('addresses none','addresses { }'),good+analytics.prior,analytics.change
 ]){
  blocked(await settingsDraft(analytics.id,lab+wrong+schedule.prior+ntp.prior,capture));
  if(wrong)blocked(await settingsDraft(ntp.id,lab+wrong+ntp.prior,capture));
 }
 for(const companion of [
  'sys ntp { }\n','sys ntp { servers none timezone UTC }\n',
  'sys url-db download-schedule urldb { }\n',schedule.change,
  'sys provision sslo { level nominal }\n',ntp.prior+ntp.prior,
  'sys other { servers none }\n',schedule.prior+ntp.change
 ])blocked(await settingsDraft(analytics.id,lab+good+companion,capture));
 for(const row of settingsRows.filter(r=>r.kind==='sslo')){
  blocked(await settingsDraft(row.id,modeledBaseline(row.modules)+good,capture));
 }
 assert.equal(calls,0);
});

test('the worker must prove unchanged companions and cannot replay a smaller baseline',async()=>{
 const base=modeledBaseline(analytics.modules)+ntp.prior+listing([2,1,0])+schedule.prior;
 for(const [mode,mutate] of [
  [1,tx=>tx.changes.push({action:'update',object:'sys ntp'})],
  [9,tx=>tx.manual_rollback.residual_objects.push(schedule.name)],
  [9,tx=>tx.manual_rollback.steps.push({action:'modify',object:ntp.name})],
  [9,tx=>tx.change_report.sha256.baseline=hash(base.replace(ntp.prior,''))]
 ]){
  let changed=false;
  const result=await settingsDraft(analytics.id,base,async data=>{
   const report=await replay(data);
   if(data.mode===mode){mutate(report);changed=true}
   return report;
  });
  assert.ok(changed);
  blocked(result);
 }
});
