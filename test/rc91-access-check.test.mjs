import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync,mkdtempSync,writeFileSync,readFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {accessFields} from '../lib/controller-summary.mjs';
import {sha} from '../lib/rc88-saved-config.mjs';
import {withControllerLock} from '../lib/rc88-controller-lock.mjs';
import {checkLocalAccess} from '../scripts/rc91-access-check.mjs';

const report=readFileSync(new URL('rc91-ve-priority.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
const evidence=sha(report);
const operations=['c8c9077ef24a99dbbcd705b98fc826b7834ee1c497d586fa57df047ce04e8ce1',
 'c6dc727dd88644dbe1fdc85f9b176d1c2842720a7af54964aa8252812b7dc34b'];
const reply={at:20000,preparedAt:15000,evidence,operations,status:'HOLD',lock:'TESTED_AND_RELEASED',offline:'MODELED_PAIR_AND_DRIFT'};
test('Studio accepts only the paired RC.91 dry-run policy and returns no execution authority',()=>{
 const {pair}=JSON.parse(report);
 assert.equal(pair.batches,80);
 assert.equal(pair.negativeControls,4);
 assert.equal(pair.unchanged,true);
 assert.equal(pair.rollbackVerified,false);
 const parse=patch=>accessFields(JSON.stringify({...reply,...patch}),20000);
 assert.equal(parse({policy:'STUDIO_PAIR'}).studioPairReservedAndReleased,true);
 for(const policy of ['APPROVED','',null,true])assert.throws(()=>parse({policy}));
 assert.throws(()=>parse({policy:'STUDIO_PAIR',exclusiveWriterProven:true}));
 assert.deepEqual(parse({}),{at:20000,preparedAt:15000,status:'HOLD',commandsMatched:true,offlineReplay:true,
  controllerLockTested:true,lockReleased:true,independentApproval:false,exclusiveWriterProven:false,
  rollbackVerified:false,deploymentEnabled:false});
 for(const patch of [{at:20001},{at:9999},{preparedAt:20001},{preparedAt:0},{status:'READY'},
  {lock:'HELD'},{offline:null},{operations:[...operations].reverse()},{operations:[operations[0],operations[0]]},
  {evidence:sha(report+' ')},{deploymentEnabled:true},{independentApproval:true},{status:'BUSY'}])
  assert.throws(()=>parse(patch));
 const busy={at:20000,status:'BUSY'};
 assert.deepEqual(accessFields(JSON.stringify(busy),20000),busy);
});

test('Studio refuses concurrent controllers, releases on all paths and detects drift',
 {skip:process.platform!=='linux'},async t=>{
 const dir=mkdtempSync(join(tmpdir(),'studio-access-'));
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const path=join(dir,'journal');
 writeFileSync(path,'unchanged',{mode:0o600});
 const summary={watermark:1,quarantined:2,controllerHolds:0,dispositions:0,recovery:{openChanges:2,missingPlans:2}};
 const read=()=>({path,summary,binding:{test:1}});
 const inspect=()=>({digest:'same',preparedAt:15000,evidence,operations});
 const modeled=()=>reply.offline;
 const run=()=>checkLocalAccess(read,inspect,modeled);
 await assert.rejects(checkLocalAccess(read,inspect,()=>null));
 await withControllerLock(path,()=>assert.rejects(run(),{code:'STUDIO_CONTROLLER_BUSY'}));
 for(const patch of [{quarantined:1},{dispositions:1},{controllerHolds:1},{watermark:Date.now()+50000}])
  await assert.rejects(checkLocalAccess(()=>({...read(),summary:{...summary,...patch}}),inspect,modeled));
 for(const changed of [2,3,4]){
  let calls=0;
  await assert.rejects(checkLocalAccess(()=>({...read(),binding:{test:++calls===changed?2:1}}),inspect,modeled));
 }
 let count=0;
 await assert.rejects(checkLocalAccess(read,()=>({...inspect(),digest:++count}),modeled));
 await assert.rejects(checkLocalAccess(read,()=>{throw Error('Unavailable')}));
 assert.equal(accessFields(JSON.stringify(await run())).controllerLockTested,true);
 await withControllerLock(path,()=>{});
 assert.equal(readFileSync(path,'utf8'),'unchanged');
});

test('Rust policy fails closed without the pinned engine and requires both directions and stale inverse rejection',
 {skip:process.platform!=='linux'||process.arch!=='x64'},async()=>{
 const {reviewPriority}=await import('../scripts/rc91-offline-review.mjs');
 if(!existsSync(new URL('../offline/bin/linux-x86_64/bigip-offline',import.meta.url))){
  assert.throws(reviewPriority,{code:'ENOENT'});
  return;
 }
 assert.equal(reviewPriority(),reply.offline);
});
