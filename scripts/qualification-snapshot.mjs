// Operator-side summarizer. No network, controller credentials, raw inventories,
// signatures, or commands cross into the browser. Evidence never grants authority.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync,lstatSync,realpathSync,readdirSync} from 'node:fs';
import {join,isAbsolute} from 'node:path';
import {checkedEditorCases,suite80} from '../test/rc80-editor.mjs';
import {services} from '../test/rc63-services.mjs';
import {inverses} from '../test/rc70-inverse.mjs';
import {checkpointCases,resumeCases} from '../test/rc72-resume.mjs';

const inputs=[
 ['rc70-live',inverses],
 ['rc72-live',resumeCases],
 ['rc72-controller',checkpointCases],
 ['rc63-live',services]
];
const profiles=['asm,ltm','apm,ltm'];
const digest=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');

export function summarize(directory,now=Date.now()){
 assert.ok(isAbsolute(directory)&&realpathSync(directory)===directory&&lstatSync(directory).isDirectory());
 const names=[],times=[],commands=new Set(),counts=[];
 for(const [source,generate] of inputs){
  const rows=generate();
  const accepted=rows.map(({id,stage})=>id+'/'+stage);
  const lists=rows.map(r=>r.commands);
  const suite=digest(lists);
  for(const list of lists)commands.add(digest(list));
  for(const modules of profiles){
   const name=source+'-'+modules+'.json';
   names.push(name);
   const file=join(directory,name),st=lstatSync(file);
   assert.ok(st.isFile()&&st.nlink===1&&st.size>0&&st.size<16384);
   times.push(st.mtimeMs);
   const raw=readFileSync(file,'utf8');
   const observed=JSON.parse(raw);
   assert.deepEqual(observed,{result:'OBSERVED',version:'17.5.1.6',build:'0.0.25',modules,
    risk:'REVIEW',explicitTag:'TAG_01070061',suite,accepted,unchanged:true,
    outcome:'VALIDATED_ONLY',rollbackVerified:false,deploymentEnabled:false});
   // Receipts are saved by the fixed runner as compact data with optional
   // separators. Refuse ambiguous duplicates instead of normalizing them.
   const saved=JSON.stringify(observed);
   assert.equal(raw.replaceAll(' ',''),saved);
  }
  counts.push(accepted.length*profiles.length);
 }
 assert.deepEqual(readdirSync(directory).sort(),names.sort());
 const first=Math.min(...times),last=Math.max(...times);
 assert.ok(last<=now&&last-first<=3600000&&now-first<=3600000);
 return {recordedAt:new Date(last).toISOString(),version:'17.5.1.6',build:'0.0.25',
  profiles,validationOnly:true,batches:counts.reduce((a,b)=>a+b,0),
  uniqueInputs:commands.size,independentInverse:counts[0],cleanup:counts[1]+counts[2],service:counts[3],
  negativeControls:names.length,rollbackVerified:false,deploymentEnabled:false};
}
// Read the additional fixed suite separately to keep the RC.77 archive reproducible.
// Neither timestamps nor an exact match authenticate the observer.
export function summarize80(directory,editorDirectory,now=Date.now()){
 const prior=summarize(directory,now);
 assert.ok(isAbsolute(editorDirectory)&&realpathSync(editorDirectory)===editorDirectory&&
  lstatSync(editorDirectory).isDirectory());
 const rows=checkedEditorCases(),accepted=rows.map(r=>r.id+'/'+r.stage);
 const names=profiles.map(modules=>'editor-'+modules+'.json');
 assert.deepEqual(readdirSync(editorDirectory).sort(),[...names].sort());
 const times=[];
 for(const [i,name] of names.entries()){
  const path=join(editorDirectory,name),st=lstatSync(path);
  assert.ok(st.isFile()&&st.nlink===1&&st.size>0&&st.size<16384);
  times.push(st.mtimeMs);
  const raw=readFileSync(path,'utf8'),row=JSON.parse(raw);
  assert.equal(raw,JSON.stringify(row));
  assert.deepEqual(row,{result:'OBSERVED',version:prior.version,build:prior.build,
   modules:profiles[i],risk:'REVIEW',explicitTag:'TAG_01070061',suite:suite80,accepted,
   unchanged:true,outcome:'VALIDATED_ONLY',rollbackVerified:false,deploymentEnabled:false});
 }
 assert.ok(times[0]>=Date.parse(prior.recordedAt)&&times[1]>=times[0]&&times[1]<=now);
 const commands=new Set([...inputs.flatMap(([,generate])=>generate()),...rows].map(row=>digest(row.commands)));
 return {...prior,recordedAt:new Date(times[1]).toISOString(),batches:prior.batches+rows.length*profiles.length,
  uniqueInputs:commands.size,negativeControls:prior.negativeControls+names.length,
  editor:{suite:suite80,acceptedPerProfile:accepted,batches:rows.length*profiles.length,
   combinedCleanupPerProfile:rows.filter(r=>r.stage.endsWith('-cleanup')).length,
   runtimeRestorations:0}};
}
if(import.meta.main){
 try{
  assert.ok([3,4].includes(process.argv.length));
  const report=process.argv.length===4?summarize80(process.argv[2],process.argv[3]):summarize(process.argv[2]);
  console.log(JSON.stringify(report,null,2));
 }catch{
  console.error('Incomplete, stale or contradictory MCP observations. No snapshot generated.');
  process.exitCode=2;
 }
}
