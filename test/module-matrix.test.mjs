import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {catalog,contract,prepare} from '../public/change-wizard.mjs';
import {fixturePlan} from './ve-qualification.mjs';
import {moduleReport} from './module-report.mjs';

const observations=JSON.parse(readFileSync('test/rc28-module-observations.json','utf8'));
const transcript=[...observations.lines,'UNCHANGED'].join('\n');
const observed=moduleReport(transcript);
const routes=JSON.parse(readFileSync('test/ve-rest-routes.json','utf8'));
const queries=readFileSync('test/ve-modules.sh','utf8');
const levels=new Map(observed.lines.filter(x=>x.startsWith('level ')).map(l=>l.split(' ').slice(1)));
const plan=fixturePlan(true);
test('read evidence is complete, redacted and never an authorization',()=>{
 assert.equal(observed.proposalVerified,false);
 assert.equal(observed.unavailable.length,13);
 assert.deepEqual(observed.unresolved,['apm','gtm','afm','pem','cgnat','avr','ilx','lc','swg','fps','vcmp','security']);
 for(const bad of [transcript.replace('UNCHANGED','CHANGED'),transcript.replace('read asm EMPTY\n',''),
   transcript.replace('read asm EMPTY','read asm EXPORTED'), 'read asm EMPTY\n'+transcript,
   transcript.replace('allocation ltm present\n','')])assert.throws(()=>moduleReport(bad));
});
for(const [module,,...tasks] of [...catalog,['dos','Discovered','Configuration change']]){
 test(module+' module read and task boundaries',()=>{
   assert.match(routes[module],/^[a-z0-9/-]+$/);
   assert.match(observations.management[module],/^(EMPTY|OBJECTS|KIND|400|404)$/);
   assert.ok(queries.includes("check_read "+module+" '"));
   assert.ok(observed.lines.some(line=>line.startsWith('read '+module+' ')));
   for(const task of tasks){
     const entry=task==='VLAN'?{module,task,object:'/Common/qa_vlan',value:'1500'}:
       task==='TLS profile'?{module,task,object:'/Common/test',value:'/Common/clientssl'}:
       task==='Certificate reference'?{module,task,object:'/Common/qa_ssl_file',value:'/Common/default.crt'}:
       task==='Route domain'?{module,task,object:'/Common/qa_rd',value:'82'}:
       task==='Static route'?{module,task,object:'/Common/qa_route',value:'203.0.113.0/24',address:'198.51.100.1'}:
       task==='Interface'?{module,task,object:'/Common/qa_edge',value:'1.1'}:
       task==='Client SSL profile'?{module,task,object:'/Common/qa_tls',value:'/Common/clientssl'}:
       task==='Server SSL profile'?{module,task,object:'/Common/qa_tls',value:'/Common/serverssl'}:
       task==='Self IP'?{module,task,object:'/Common/qa_local',value:'/Common/qa_isolated',address:'198.18.77.1/29'}:
       plan.changes.find(c=>c.module===module&&c.task===task);
     const adapter=contract(module,task);
     assert.equal(adapter.apply,false);
     if(entry){
       assert.deepEqual(adapter.modelTargets,['17.5.1.6']);
       assert.deepEqual(prepare([entry],levels).holds,[]);
       assert.throws(()=>prepare([{...entry,object:'/Common/n; quit'}],levels));
       const disabled=new Map(levels).set(['ssl','sys-file'].includes(module)?'ltm':module,'none');
       assert.ok(prepare([entry],disabled).holds.length);
     }else{
       assert.deepEqual(adapter.modelTargets,[]);
       for(const flag of ['none','nominal','minimum','dedicated']){
         const combined=prepare([plan.changes[0],{module,task,object:'/Common/example',value:'intent',command:'injected'}],new Map([[module,flag]]));
         assert.ok(combined.holds.length);
         assert.equal(combined.changes.at(-1).command,null);
       }
     }
   }
 });
}
test('RC.28 fixed transaction edits reproduce cleanly in the bundled worker and fail on partial transactions',async()=>{
 assert.equal(plan.changes.length,9);
 assert.equal(new Set(plan.changes.map(x=>x.task)).size,8);
 const context={TextEncoder,TextDecoder,atob,postMessage:r=>context.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),context);
 const commands=plan.changes.map(x=>x.command);
 async function check(lines){
   await context.onmessage({data:{mode:7,strict:true,base:'sys global-settings { hostname lab.example.invalid }\n',
     change:lines.join('\n'),network:'',target:'17.5.1.6'}});
   return context.result;
 }
 const full=await check(commands);
 assert.equal(full.status,'PASS');
 assert.equal(full.rollback_gate.verified,true);
 assert.equal(full.generated_rollback.command_count,6);
 assert.equal(full.generated_rollback.matches_baseline,true);
 for(let n=1;n<=commands.length;n++){
   const failed=await check([...commands.slice(0,n),'modify ltm pool /Common/absent monitor /Common/http']);
   assert.equal(failed.status,'FAIL');
 }
});
test('a virtual server change follows creation even when added first',()=>{
 const [change,create]=['Virtual server pool','Create virtual server'].map(task=>plan.changes.find(x=>x.task===task));
 const ordered=prepare([change,create]);
 assert.deepEqual(ordered.changes.map(x=>x.task),[create.task,change.task]);
});

for(const module of ['asm','apm']){
 test('native inventory distinguishes hidden paths on LTM + '+module,()=>{
   const capture=JSON.parse(readFileSync('test/rc29-inventory-'+module+'.json','utf8'));
   const input=[...capture.lines,'UNCHANGED'].join('\n');
   assert.deepEqual(moduleReport(input),capture);
   assert.equal(capture.blocked.length,module==='asm'?11:12);
   assert.deepEqual(capture.unresolved,[]);
   assert.equal(capture.proposalVerified,false);
   for(const change of [
     ['level gtm none','level gtm nominal','gtm'],
     ['allocation gtm zero','allocation gtm present','lc'],
     ['read afm TOKEN_policy','read afm TOKEN_firewall','afm'],
     ['platform vcmp VE_NO_ALLOCATION\n','','vcmp'],
     ['read pem TOKEN_pem','read pem SYNTAX','pem'],
     ['read ltm EMPTY','read ltm WARNING','ltm']
   ]){
     const [from,to,key]=change;
     assert.ok(moduleReport(input.replace(from,to)).unresolved.includes(key));
   }
 });
}

test('GTM provisioning exposes Wide IP and link reads without claiming LC qualification',()=>{
 const capture=JSON.parse(readFileSync('test/rc29-inventory-gtm.json','utf8'));
 assert.deepEqual(moduleReport([...capture.lines,'UNCHANGED'].join('\n')),capture);
 for(const line of ['level gtm nominal','allocation gtm present','level lc none','read gtm EMPTY','read lc EMPTY']){
   assert.ok(capture.lines.includes(line));
 }
 assert.equal(capture.proposalVerified,false);
 assert.ok(capture.unavailable.includes('lc'));
});
