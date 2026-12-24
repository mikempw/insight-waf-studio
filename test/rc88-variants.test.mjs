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
