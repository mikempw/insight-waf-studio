// Generate only public counts and the fixed editor command templates. No
// device exports or controller identities enter the shipped application.
import {summarize80} from './qualification-snapshot.mjs';
import {checkedEditorCases,suite80} from '../test/rc80-editor.mjs';
import assert from 'node:assert/strict';
import {writeFileSync,readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';

export function editorIndex(report){
 const cases=checkedEditorCases();
 assert.equal(report.version,'17.5.1.6');
 assert.equal(report.build,'0.0.25');
 assert.deepEqual(report.profiles,['asm,ltm','apm,ltm']);
 assert.equal(report.validationOnly,true);
 assert.equal(report.rollbackVerified,false);
 assert.equal(report.deploymentEnabled,false);
 assert.equal(report.negativeControls,10);
 assert.equal(report.uniqueInputs,100);
 assert.equal(report.batches,214);
 assert.deepEqual(report.editor,{
  suite:suite80,acceptedPerProfile:cases.map(r=>r.id+'/'+r.stage),
  batches:38,combinedCleanupPerProfile:9,runtimeRestorations:0});
 return cases.map(({id,stage,commands})=>({id,kind:stage.endsWith('-cleanup')?'cleanup':'change',commands}));
}

if(import.meta.main){
 assert.equal(process.argv.length,4);
 const record=summarize80(process.argv[2],process.argv[3]);
 const index=editorIndex(record);
 const raw=JSON.stringify(record,null,2)+'\n';
 const sha=createHash('sha256').update(raw).digest('hex');
 const file=name=>new URL('../'+name,import.meta.url);
 const readiness=readFileSync(file('public/readiness.mjs'),'utf8');
 const recorded=readFileSync(file('public/recorded-batches.mjs'),'utf8');
 const diagnostic=readFileSync(file('scripts/release-readiness.mjs'),'utf8');
 const marker=/export const run=\{[\s\S]*?\n\};/;
 const table=/export const editorRows=.*;/;
 const hash=/'test\/rc80-live.json': '[0-9a-f]{64}'/;
 assert.ok(marker.test(readiness)&&table.test(recorded)&&hash.test(diagnostic));
 writeFileSync(file('test/rc80-live.json'),raw);
 writeFileSync(file('public/readiness.mjs'),readiness.replace(marker,'export const run='+raw.trim()+';'));
 writeFileSync(file('public/recorded-batches.mjs'),recorded.replace(table,'export const editorRows='+JSON.stringify(index)+';'));
 writeFileSync(file('scripts/release-readiness.mjs'),diagnostic.replace(hash,"'test/rc80-live.json': '"+sha+"'"));
 console.log('Recorded',record.batches,'accepted checks and',record.negativeControls,'expected rejections. No deployment authorized.');
}
