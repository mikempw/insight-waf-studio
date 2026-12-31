// Backlog accounting is deliberately separate from deployment eligibility.
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
import test from 'node:test';
import {extendedOperation,extendedQualified} from '../public/extended-operations.mjs';
import {exerciseOperation} from '../public/operation-exercise.mjs';
import {examples as a} from '../public/operation-examples-a.mjs';
import {examples as b} from '../public/operation-examples-b.mjs';
import {protectionRow} from '../lib/protection107.mjs';
import {requireProtectionQualification} from '../lib/protection-qualification107.mjs';
import {matchesCacheReceipts} from './cache107-receipt.mjs';
import {matchesDetachedReceipts} from './detached107-receipt.mjs';
import {matchesFileReceipts} from './file107-receipt.mjs';
import {matchesAttachmentReceipts} from './attachment107-receipt.mjs';
import attachment from '../evidence/attachment-107-live.json' with {type:'json'};
import files from '../evidence/file-107-live.json' with {type:'json'};
import {matchesLinkReceipts} from './link107-receipt.mjs';
import {matchesFpsReceipts} from './fps107-receipt.mjs';
import fps from '../evidence/fps-107-live.json' with {type:'json'};
import {matchesCarrierReceipts} from './carrier107-receipt.mjs';
import carriers from '../evidence/carrier-107-live.json' with {type:'json'};
import {ve107Form} from '../public/ve-scope107.mjs';
import {file107Form,pairedFileFamilies} from '../public/file-scope107.mjs';
import {matchesRequestReceipts} from './request107-receipt.mjs';
import cache from '../evidence/cache-107-live.json' with {type:'json'};
import detached from '../evidence/detached-107-live.json' with {type:'json'};
import protection from '../evidence/protection-107-live.json' with {type:'json'};

const table=name=>readFileSync(new URL('../'+name+'.md',import.meta.url),'utf8')
 .split('\n').filter(s=>/^\| \d+ \|/.test(s)).map(s=>s.split('|').slice(1).map(cell=>cell.trim()));
const tracker=table('VE-STATUS-107');
const digest=s=>createHash('sha256').update(s).digest('hex');
function preview(id){
 const [,module,task]=tracker.find(([n])=>n===id);
 const op=extendedOperation(module,task);
 const {before,after}=[...a,...b].find(r=>r.module===module&&r.task===task);
 const {object,value,address}=op;
 const result=exerciseOperation({module,task,object,value,address},before,after);
 assert.equal(result.deploymentEnabled,false);
 assert.equal(result.rollbackVerified,false);
 return result;
}

test('the 41-row tracker identifies narrow examples without promoting or double-counting aliases',()=>{
 const original=table('VE-BACKLOG-106').filter(r=>['P','C'].includes(r[3]));
 assert.equal(original.length,41);
 assert.deepEqual(tracker.map(r=>r.slice(0,3)),original.map(r=>r.slice(0,3)));
 const paired=tracker.filter(row=>row[3].startsWith('**Paired**'));
 const direct=Number(Boolean(ve107Form('asm','WAF policy')));
 const udp=Number(Boolean(ve107Form('gtm','DNS listener')));
 assert.equal(direct,1);
 const linkEnabled=pairedFileFamilies.includes('link');
 const requestEnabled=pairedFileFamilies.includes('request');
 assert.deepEqual(paired.map(r=>r[0]),['3','4','5','6','7','8','9','10','11','12','14','15','16','17','18','19',...(requestEnabled?['20']:[]),'21',
  ...(udp?['29']:[]),...(linkEnabled?['30']:[]),'34','35','39']);
 assert.equal(tracker.length-paired.length,22-direct-udp-Number(linkEnabled)-Number(requestEnabled));
 const selected=tracker.filter(([,module,task])=>ve107Form(module,task));
 assert.deepEqual(selected,paired);
 const proposals=new Set(selected.map(([,module,task])=>ve107Form(module,task).change));
 assert.equal(proposals.size,16+direct+udp+Number(linkEnabled)+Number(requestEnabled));
 if(linkEnabled){
  const doc=name=>readFileSync(new URL('../'+name+'.md',import.meta.url),'utf8');
  assert.ok(doc('VE-STATUS-107').includes((tracker.length-paired.length)+' open rows'));
  assert.ok(doc('VE-QUALIFICATION-107').includes(paired.length+' of 41 forms now have paired results for '+(udp?'twenty':'nineteen')+' distinct fixed changes'));
  assert.match(doc('README'),udp?/Twenty-three of the 41 forms/:/Twenty-two of the 41 forms/);
 }
 assert.equal(matchesFileReceipts(files),true);
 assert.equal(files.trials.length,4);
 assert.equal(matchesCarrierReceipts(carriers),true);
 assert.equal(carriers.trials.length,4);
 assert.equal(matchesFpsReceipts(fps),true);
 assert.equal(fps.trials.length,2);
 assert.ok(fps.trials.every(t=>t.result.family==='fps'&&t.result.modules==='fps,ltm'));
 assert.equal(matchesAttachmentReceipts(attachment),true);
 const records=[...attachment.trials,...files.trials,...carriers.trials,...fps.trials];
 const fileRows=['5','7','8','34','35','39'];
 if(linkEnabled){
  const link=JSON.parse(readFileSync(new URL('../evidence/link-107-live.json',import.meta.url),'utf8'));
  assert.equal(matchesLinkReceipts(link),true);
  assert.ok(link.trials.every(t=>t.result.family==='link'&&t.result.modules==='gtm,ltm'));
  records.push(...link.trials);
  fileRows.push('30');
 }
 if(requestEnabled){
  const request=JSON.parse(readFileSync(new URL('../evidence/request-107-live.json',import.meta.url),'utf8'));
  assert.equal(matchesRequestReceipts(request),true);
  assert.ok(request.trials.every(({result:r})=>r.family==='request'&&r.modules==='apm,ltm'&&
   !r.attached&&!r.sessionVerified&&!r.trafficVerified));
  records.push(...request.trials);
  fileRows.push('20');
 }
 assert.equal(new Set(records.map(t=>t.grant)).size,records.length);
 for(const id of fileRows){
  const [,module,task]=tracker.find(r=>r[0]===id);
  const fixed=file107Form(module,task);
  assert.ok(pairedFileFamilies.includes(fixed.family));
  const runs=records.filter(t=>t.result.family===fixed.family);
  assert.deepEqual(runs.map(t=>t.slot).sort(),[1,2]);
  for(const row of runs){
   assert.equal(row.result.proposal,digest(fixed.merge));
   assert.equal(row.result.inverse,digest(fixed.undo));
  }
 }
 for(const [,module,task] of tracker)assert.equal(extendedQualified(module,task),false);
 assert.ok(matchesCacheReceipts(cache));
 assert.ok(matchesDetachedReceipts(detached));
 const all=[...cache.trials,...detached.trials,...protection.trials];
 assert.equal(new Set(all.map(t=>t.grant)).size,all.length);
 assert.equal(all.reduce((n,t)=>n+(t.result.batches?.length??1),0),22);
});

test('single-command previews correspond to the recorded proposal and separate inverse on both slots',()=>{
 assert.deepEqual(preview('15').commands,preview('16').commands);
 for(const [id,family] of [['3','cache'],['4','resolver'],['6','app'],['15','dos'],['16','dos']]){
  const observed=[...cache.trials,...detached.trials].filter(t=>t.result.family===family);
  assert.deepEqual(observed.map(t=>t.slot).sort(),[1,2]);
  const {commands,inverse}=preview(id);
  for(const {result} of observed){
   assert.equal(result.proposal,digest(commands.join('\n')));
   assert.equal(result.inverse,digest(inverse.join('\n')));
  }
 }
});

test('an access pair proves one transaction per device and cannot qualify either standalone form',()=>{
 const commands=['17','18'].flatMap(id=>{
  const result=preview(id);
  assert.equal(result.status,'HOLD');
  assert.deepEqual(result.inverse,[]);
  return result.commands;
 });
 const linked=detached.trials.filter(t=>t.result.family==='linked');
 assert.deepEqual(linked.map(t=>t.slot).sort(),[1,2]);
 for(const {result} of linked)assert.equal(result.proposal,digest(commands.join('\n')));
});

test('both protection examples require pinned receipts across all three runtimes on both devices',()=>{
 const [filter]=preview('21').commands;
 const bot='create security bot-defense profile /Common/qa_bot api-access-strict-mitigation disabled';
 for(const command of [filter,bot]){
  assert.equal(requireProtectionQualification([protectionRow(command)]),true);
  for(const {result} of protection.trials){
   assert.equal(result.batches.filter(b=>b.digest===digest(command)).length,1);
  }
 }
});
