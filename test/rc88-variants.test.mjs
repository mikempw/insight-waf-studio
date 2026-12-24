import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import test from 'node:test';
import {predictVariants} from '../scripts/rc88-variants.mjs';
import {predictionRequest} from '../scripts/rc88-predict.mjs';
import {selectCases,parseCorpus} from './ve-corpus.mjs';

test('100 fixed renames have frozen preflight forecasts and one argument-free MCP tool',async()=>{
 const bytes=readFileSync('test/rc88-variant-forecasts.json','utf8').replaceAll('\r\n','\n');
 assert.equal(createHash('sha256').update(bytes).digest('hex'),'0c3c193bf24860be49bf3e3fc73d5be66a4696ee6dce22ed544464ca50561237');
 const plan=await predictVariants();
 assert.deepEqual(plan,JSON.parse(bytes));
 const key='rc88-full-asm-variants',rows=selectCases(key);
 assert.deepEqual(rows,selectCases('rc88-full-apm-variants'));
 assert.equal(new Set(rows.map(r=>r.sha256)).size,100);
 const transcript=rows.map(r=>r.sha256+' 0 ACCEPTED').join('\n')+'\nUNCHANGED\n';
 assert.equal(parseCorpus(transcript,key).rows.length,100);
 for(const changed of [transcript.slice(1),transcript.replace('ACCEPTED','MONITOR_WARNING'),
  transcript.replace('ACCEPTED','APM_LOG_WARNING'),transcript.replace('UNCHANGED','')])
  assert.throws(()=>parseCorpus(changed,key));
 const lines=predictionRequest(true,'variants').trimEnd().split('\n');
 const {name,arguments:args}=JSON.parse(lines.pop()).params;
 assert.deepEqual(args,{});
 assert.equal(name,'bigip_lab_full_rc88_variants');
 const proc=spawnSync(process.execPath,['test/ve-protocol.mjs','root','192.0.2.1','/private/mock',
  'full-rc88-variants@192.0.2.1'],{input:lines.join('\n')+'\n',encoding:'utf8',timeout:10000});
 assert.equal(proc.status,0);
 const {tools}=JSON.parse(proc.stdout.trimEnd().split('\n').at(-1)).result;
 assert.equal(tools.length,1);
 assert.equal(tools[0].name,name);
 assert.deepEqual(tools[0].inputSchema,{type:'object',properties:{},additionalProperties:false});
});

test('second prefix comparison is advisory and keeps the original forecasts intact',async()=>{
 const {compareVariants}=await import('../scripts/rc88-variants.mjs');
 const prior=await compareVariants(JSON.parse(readFileSync('test/rc88-variants-live.json')));
 assert.deepEqual(prior,{outcomes:{ACCEPTED:52,REJECTED:146,WARNING:2},conflicts:[],abstentions:23,
  diagnostics:[{index:357,asm:'01020056',apm:'01020036'}]});
 const bytes=readFileSync('test/rc88-followup-forecasts.json','utf8').replaceAll('\r\n','\n');
 assert.equal(createHash('sha256').update(bytes).digest('hex'),'e4b7ee11c95caeda678d146114d91c031a2177b95977c7cca24555f4aea06a02');
 const plan=await predictVariants(true);
 assert.deepEqual(plan,JSON.parse(bytes));
 const rows=selectCases('rc88-full-asm-followup');
 assert.equal(rows.length,128);
 assert.deepEqual(selectCases('rc88-full-apm-followup'),rows);
 assert.equal(rows[103].text,selectCases('rc88-full-asm-variants')[25].text.replace('pool /Common/vx_absent ','pool /Common/vx_pool '));
 const {compareNames}=await import('../public/rc88-name-comparison.mjs');
 const {modeledBaseline}=await import('../public/merge-generator.mjs');
 const {workerBytes}=await import('./rc88-cross-trial.mjs');
 const {runInNewContext}=await import('node:vm');
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(workerBytes(),ctx);
 const modules='asm,ltm',base=modeledBaseline(modules),change=rows[22].text;
 await ctx.onmessage({data:{mode:1,strict:true,base,change,target:'17.5.1.6',network:''}});
 const tx=ctx.result;
 const hint=await compareNames(base,change,modules,tx);
 assert.ok(hint.blocked&&!hint.match&&!hint.eligible&&!hint.nativeVerified&&!hint.rollbackVerified&&!hint.deploymentEnabled);
 assert.equal(hint.decision,'UNKNOWN');
 for(const args of [[base+' ',change,modules,tx],[base,change+' ',modules,tx],[base,change,'ltm',tx],
    [base,change,modules,{...tx,network_objects:1}],[base,change,modules,{...tx,strict:false}]])
  assert.equal(await compareNames(...args),null);
});

test('second paired run confirms the name comparisons and accepts the repaired pool reference',async()=>{
 const {compareVariants}=await import('../scripts/rc88-variants.mjs');
 const second=JSON.parse(readFileSync('test/rc88-followup-live.json'));
 const first=JSON.parse(readFileSync('test/rc88-variants-live.json'));
 const repeat=JSON.parse(readFileSync('test/rc88-repeat-live-6.json'));
 assert.ok(first.started>repeat.finished&&second.started>first.finished);
 assert.equal(new Set([repeat,first,second].map(r=>r.evidence)).size,3);
 const report=await compareVariants(second,true);
 assert.deepEqual(report,{outcomes:{ACCEPTED:108,REJECTED:146,WARNING:2},abstentions:0,conflicts:[],diagnostics:[]});
 for(const rows of second.reports){
  assert.equal(rows[25][1],'MCPD_REJECTED');
  assert.equal(rows[103][1],'ACCEPTED');
  assert.ok(rows.slice(100).every(r=>r[1]==='ACCEPTED'));
 }
 const changed=structuredClone(second);
 changed.reports[0][103]=[1,'MCPD_REJECTED','01020056'];
 await assert.rejects(compareVariants(changed,true));
});
