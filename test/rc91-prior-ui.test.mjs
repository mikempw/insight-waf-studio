import assert from 'node:assert/strict';
import test from 'node:test';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import data from '../public/qualification-data.mjs';
import {settingsDraft,settingsGuide,settingsPanel,settingsRows} from '../public/rc88-settings-draft.mjs';
import {checkPriorReceipt} from './rc91-prior-trial.mjs';
import {singletons} from './rc46-platform.mjs';

const text=readFileSync(new URL('./rc91-ve-prior.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
const rows=data.rows.filter(r=>r.reviewAction==='platform');

test('prior-state wording is pinned to both discarded VE runs and the effective fields checked',()=>{
 assert.equal(createHash('sha256').update(text).digest('hex'),
  '499793d16387d93e3210bd19b8e0b1dae347e3f379b08b19069b26b83bf326fa');
 const receipt=checkPriorReceipt(JSON.parse(text));
 assert.equal(receipt.evidence,'c1d8f4ca8eb284c1c55f3e88603816455b41aef5c988de9769fa7e2f94b01413');
 assert.equal(receipt.validationOnly,true);
 assert.equal(receipt.unchanged,true);
 assert.equal(receipt.rollbackVerified,false);
 assert.equal(receipt.deploymentEnabled,false);
 assert.deepEqual(receipt.reports.map(r=>r.modules),['asm,ltm','apm,ltm']);
 for(const row of receipt.reports){
  assert.deepEqual(row.stanzas,{ntp:'EMPTY',analytics:'ABSENT',schedule:'ABSENT',sslo:'ABSENT'});
  assert.deepEqual(row.effective,{ntp:'MATCH',analytics:'MATCH',schedule:'MATCH',sslo:'MATCH'});
  assert.deepEqual(row.accepted,['ntp','analytics','schedule'].flatMap(k=>
   ['forward','inverse','combined'].map(phase=>k+'/'+phase)));
 }
 const expected={ntp:'servers none',analytics:'offbox-protocol none offbox-tcp-addresses none offbox-tcp-port 0',
  schedule:'status true',sslo:'level none'};
 for(const item of settingsRows){
  assert.equal(item.version,receipt.version);
  assert.equal(item.build,receipt.build);
  assert.equal(singletons.get(item.change.trim())[1],expected[item.kind]);
 }
});

function panel(row){
 const previous=Object.getOwnPropertyDescriptor(globalThis,'document');
 globalThis.document={createElement:tag=>({
  tag,children:[],textContent:'',append(...children){this.children.push(...children)},setAttribute(){}
 })};
 try{return settingsPanel(row)}
 finally{
  if(previous)Object.defineProperty(globalThis,'document',previous);
  else delete globalThis.document;
 }
}

test('each matching panel separates original stanzas from effective values, without extending the trial to SSLO',()=>{
 assert.equal(rows.length,7);
 for(const row of rows){
  const item=settingsRows.find(s=>s.id===row.sources[0][1]);
  const box=panel(row);
  const copy=box.children.map(c=>c.textContent).join(' ');
  assert.match(copy,/Recorded VE checks · TMOS 17\.5\.1\.6 build 0\.0\.25/);
  assert.match(copy,/ASM \+ LTM and APM \+ LTM/);
  assert.match(copy,/Nothing was committed/);
  assert.match(copy,/Restoration on a device remains unverified/);
  assert.match(copy,/does not cover your current configuration or edits/);
  const shape={
   ntp:/NTP stanza was empty.*effective server list was empty.*time\.example\.invalid/,
   analytics:/analytics stanza was absent.*no off-box protocol or TCP addresses and port 0/,
   schedule:/schedule stanza was absent.*effective download schedule was enabled/,
   sslo:/SSLO provisioning stanza was absent.*effective level was none/
  };
  assert.match(copy,shape[item.kind]);
  if(item.kind==='sslo'){
   assert.match(copy,/only read SSLO settings/);
   assert.doesNotMatch(copy,/MCPD accepted|forward change/);
   if(!item.prior)assert.ok(!box.children.some(c=>c.tag==='button'));
  }else{
   assert.match(copy,/MCPD accepted three validation-only transactions on each VE/);
   assert.match(copy,/forward change and inverse separately, then both together/);
   assert.match(copy,/All three transactions were discarded/);
  }
 }
});

test('recorded checks cannot fill a missing prior setting or follow an edited declaration',async()=>{
 for(const row of rows){
  const item=settingsRows.find(s=>s.id===row.sources[0][1]);
  assert.match(settingsGuide(item.id),/Do not fill them from lab defaults/);
  const edited=structuredClone(row);
  edited.platformExample.change+=' ';
  const panelText=panel(edited).children.map(c=>c.textContent).join(' ');
  assert.match(panelText,/does not match a reviewed profile/);
  assert.doesNotMatch(panelText,/Recorded VE checks/);
  for(const suffix of ['',item.name+' { }\n']){
   let called=false;
   const result=await settingsDraft(item.id,row.platformExample.base+suffix,()=>{called=true});
   assert.equal(called,false);
   assert.equal(result.status,'BLOCKED');
   assert.equal(result.inverse,'');
   assert.equal(result.proposal,'');
   for(const flag of ['rollbackVerified','nativeVerified','eligible','deploymentEnabled'])assert.equal(result[flag],false);
  }
 }
});
