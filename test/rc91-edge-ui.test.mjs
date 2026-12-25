import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {edgeExamples} from '../public/rc91-edge-examples.mjs';
import {privateExamples} from '../public/rc91-private-examples.mjs';
import {edgeDraft,edgeForInputs,edgeComparison} from '../public/rc91-edge-builder.mjs';

const profiles=['asm,ltm','apm,ltm'];
const sha=text=>createHash('sha256').update(text).digest('hex');
const groups=[['edge',edgeExamples()],['private',privateExamples()]];

test('both edge inventories preserve all three attachment modes, distinct scopes and listener ports',()=>{
 const all=groups.flatMap(([,rows])=>rows);
 assert.equal(new Set(all.map(row=>row.text)).size,125);
 assert.equal(new Set(all.map(row=>row.id)).size,125);
 for(const {id,group,text,repair} of all){
  const privateIP=group.startsWith('private-');
  for(const profile of profiles){
   const draft=edgeDraft(id,profile);
   assert.equal(draft.text,text);
   assert.equal(draft.deploymentEnabled,false);
   assert.ok(Object.isFrozen(draft));
   assert.deepEqual(draft,edgeForInputs(draft.base,text,profile));
   assert.deepEqual(draft.clients,privateIP?['10.71.6.8','10.71.6.9']:['192.0.2.8','192.0.2.9']);
   assert.equal(draft.request.hostname,privateIP?'orders91.example.invalid':'edge91.example.invalid');
   assert.equal(draft.request.destination,privateIP?'10.71.22.111':'198.51.100.111');
   assert.equal(draft.request.port,id.endsWith('-service-port')?8443:443);
   assert.equal(draft.udp.port,id.endsWith('-udp-port')?5353:53);
   assert.equal(draft.tcp.port,53);
   for(const resolver of [draft.tcp,draft.udp]){
    assert.equal(resolver.destination,privateIP?'192.168.71.53':'203.0.113.53');
    assert.equal(resolver.firewall==='No listener AFM policy',!group.endsWith('shared'));
   }
   assert.ok(draft.web.firewall.startsWith(group.endsWith('staged')?'Staged':'Enforced'));
   assert.equal(Boolean(draft.advice),!!repair,id);
   if(repair)assert.equal(repair,group+'-standard');
  }
 }
});

for(const [part,rows] of groups)test(part+' corrections require two exact rejected inputs and two accepted comparisons',async t=>{
 const record=JSON.parse(readFileSync(new URL('rc91-ve-matrix-'+part+'.json',import.meta.url)));
 assert.equal(record.inputs,sha(JSON.stringify(rows.map(row=>sha(row.text)))));
 assert.equal(record.validationOnly,true);
 assert.equal(record.unchanged,true);
 assert.equal(record.rollbackVerified,false);
 assert.equal(record.deploymentEnabled,false);
 assert.deepEqual(record.profiles.map(p=>p.modules),profiles);
 let offered=0;
 for(const [i,{id,text,repair}] of rows.entries()){
  const rejected=record.reports.every(report=>['INPUT_REJECTED','MCPD_REJECTED','SYNTAX_REJECTED'].includes(report[i][1]));
  for(const profile of profiles){
   const {base}=edgeDraft(id,profile);
   const fix=await edgeComparison(base,text,profile);
   assert.equal(!!fix,rejected,id+' '+profile);
   if(!fix)continue;
   assert.ok(Object.isFrozen(fix));
   assert.equal(fix.text,edgeDraft(repair,profile).text);
   const j=rows.findIndex(row=>row.id===repair);
   assert.ok(record.reports.every(report=>report[j][1]==='ACCEPTED'));
   assert.equal(fix.sha256,sha(fix.text));
   for(const key of ['eligible','deploymentEnabled','rollbackVerified'])assert.equal(fix[key],false);
   offered++;
  }
 }
 assert.ok(offered>0);
 t.diagnostic(offered+' paired alternatives across both modeled profiles');
});

test('stale declarations, baselines and absent profile identities cannot inherit review or corrections',async()=>{
 for(const [part,rows] of groups){
  const row=edgeDraft(rows.find(r=>r.id.endsWith('enforced-no-filter')).id,profiles[0]);
  for(const values of [[row.base+' ',row.text,row.profile],[row.base,row.text+' ',row.profile],
   [row.base,row.text,profiles[1]],[row.base,row.text,null],[row.base,row.text,'afm,gtm,ltm,asm']]){
   assert.equal(edgeForInputs(...values),null,part);
   assert.equal(await edgeComparison(...values),null,part);
  }
 }
});
