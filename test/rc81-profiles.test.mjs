import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,writeFileSync,rmSync,readFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {runInNewContext} from 'node:vm';
import {profileCases,suite81} from './rc81-profiles.mjs';
import {pairedProfiles} from '../scripts/rc81-evidence.mjs';
import {profileRun} from '../public/readiness.mjs';
import {profileRows,recordedBatch} from '../public/recorded-batches.mjs';
import {ruleBatch,prepare,ruleModel} from '../public/change-wizard.mjs';
import {isInspection} from './rc57-authority.mjs';
import {prefixScript} from './rc60-prefix.mjs';

test('fixed validation has exact offline inverses, no live restoration and no user arguments',async()=>{
 assert.equal(isInspection('profiles81'),true);
 assert.equal(isInspection('profiles81-write'),false);
 assert.equal(prefixScript('','profiles81').match(/^check [0-9]+ /gm).length,10);
 let tx;
 const ctx={atob,TextEncoder,TextDecoder,postMessage:x=>tx=x};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 const rows=profileCases();
 assert.equal(profileRows.length,rows.length);
 for(const [i,{commands,undo,id}] of rows.entries()){
  const change=commands.join('\n');
  assert.deepEqual(profileRows[i],{id,commands,kind:undo?'change':'cleanup'});
  assert.equal(recordedBatch(change).kind,profileRows[i].kind);
  assert.equal(recordedBatch(change.replaceAll('/Common/qa_', '/Common/different_')),null);
  await ctx.onmessage({data:{mode:7,change,base:'#TMSH-VERSION: 17.5.1.6\nsys global-settings { hostname lab.example.invalid }\n',target:'17.5.1.6',strict:true,network:''}});
  assert.equal(tx.status,'PASS');
  assert.equal(tx.native_verified,false);
  if(undo)assert.equal(tx.generated_rollback.script,undo.join('\n')+'\n');
  else assert.equal(tx.change_report.decision,'NO_CHANGE');
 }
});

test('reject conflicting interface or TLS dependencies and preserve dependency order',()=>{
 const [client,,server,,port,,listener,,self]=profileCases().map(x=>x.commands);
 const edit=cmd=>ruleBatch(cmd)[0];
 const [a,b,c,v,s]=[client[0],server[0],port[0],listener.at(-1),self.at(-1)].map(edit);
 for(const creation of [a,b,c])assert.deepEqual(creation.adapter.mcp,[]);
 assert.ok(v.adapter.mcp.includes('bigip_lab_validate_transaction'));
 for(const [first,second] of [[a,v],[c,s]]){
  const {changes,holds}=prepare([second,first]);
  assert.deepEqual(holds,[]);
  assert.deepEqual(changes.map(x=>x.command),[first.command,second.command]);
  assert.doesNotMatch(ruleModel(changes),/qa_edge|qa_tls/);
 }
 for(const pair of [[b,v],[c,{...c,object:'/Common/other'}],[a,b],[c,edit('create net vlan /Common/qa_edge')]])
  assert.ok(prepare(pair).holds.length);
 for(const cmd of [client[0]+' key /Common/test',client[0].replace('clientssl','serverssl'),
  port[0].replace('1.1','mgmt'),port[0].replace('untagged','tagged'),port[0].replace('qa_edge','vlan')])
   assert.throws(()=>ruleBatch(cmd));
});

test('two complete, ordered profile receipts are required',t=>{
 const dir=mkdtempSync(join(tmpdir(),'profiles-'));
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const file=m=>join(dir,'editor-'+m+'.json');
 const row=modules=>({result:'OBSERVED',version:'17.5.1.6',build:'0.0.25',modules,risk:'REVIEW',
  explicitTag:'TAG_01070061',suite:suite81,accepted:profileCases().map(x=>x.id+'/'+x.stage),
  unchanged:true,outcome:'VALIDATED_ONLY',rollbackVerified:false,deploymentEnabled:false});
 const now=Date.now()+5000;
 for(const m of ['asm,ltm','apm,ltm'])writeFileSync(file(m),JSON.stringify(row(m)));
 const result=pairedProfiles(dir,now);
 assert.deepEqual({...result,recordedAt:profileRun.recordedAt},profileRun);
 assert.deepEqual(JSON.parse(readFileSync('test/rc81-live.json')),profileRun);
 assert.throws(()=>pairedProfiles(dir,now+3600000));
 for(const change of [{rollbackVerified:true},{modules:'asm,ltm'},{unchanged:false},{accepted:[]},{deploymentEnabled:true},{explicitTag:'CLEAN'}]){
  writeFileSync(file('apm,ltm'),JSON.stringify({...row('apm,ltm'),...change}));
  assert.throws(()=>pairedProfiles(dir,now));
 }
});
