import {networkCases82,suite82} from '../test/rc82-network.mjs';
import {additionCases82,additionSuite82} from '../test/rc82-additions.mjs';
import {selectCases,parseCorpus} from '../test/ve-corpus.mjs';
import {mergeExamples} from '../public/merge-examples.mjs';
import {readFileSync,writeFileSync,lstatSync,readdirSync,realpathSync} from 'node:fs';
import {join,isAbsolute} from 'node:path';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';

export function collect(dirs,now=Date.now()){
 assert.equal(dirs.length,3);
 const profiles=['asm,ltm','apm,ltm'],version='17.5.1.6',build='0.0.25';
 const sets=[[networkCases82(),suite82],[additionCases82(),additionSuite82]];
 let previous=now-3600000;
 for(const [n,d] of dirs.entries()){
  assert.ok(isAbsolute(d)&&realpathSync(d)===d&&lstatSync(d).isDirectory());
  const names=profiles.map(m=>(n===0?'merge-':'editor-')+m+'.json');
  assert.deepEqual(readdirSync(d).sort(),names.toSorted());
  for(const [i,modules] of profiles.entries()){
   const path=join(d,names[i]),st=lstatSync(path);
   assert.ok(st.isFile()&&st.nlink===1&&st.size>0&&st.size<16384&&st.mtimeMs>=previous&&st.mtimeMs<=now);
   previous=st.mtimeMs;
   const raw=readFileSync(path,'utf8'),r=JSON.parse(raw);
   assert.equal(JSON.stringify(r),raw);
   if(!n){
    const key='rc82-'+modules.split(',')[0];
    const transcript=selectCases(key).map(c=>c.sha256+' 0 ACCEPTED').concat('UNCHANGED').join('\n');
    assert.deepEqual(r,{...parseCorpus(transcript,key),rollbackVerified:false,deploymentEnabled:false});
   }else{
    const [cases,suite]=sets[n-1];
    assert.deepEqual(r,{result:'OBSERVED',version,build,modules,risk:'REVIEW',explicitTag:'TAG_01070061',suite,
     accepted:cases.map(c=>c.id+'/'+c.stage),unchanged:true,outcome:'VALIDATED_ONLY',rollbackVerified:false,deploymentEnabled:false});
   }
  }
 }
 const rows=sets.flatMap(([cases])=>cases.map(({id,stage,commands})=>({id,kind:stage.endsWith('-cleanup')?'cleanup':'change',commands})));
 const summary={recordedAt:new Date(previous).toISOString(),version,build,profiles,validationOnly:true,
  suites:sets.map(s=>s[1]),batches:rows.length*2,negativeControls:4,
  merge:mergeExamples.map(({sha256,modules,tasks})=>({sha256,modules,tasks})),
  rollbackVerified:false,runtimeRestorations:0,deploymentEnabled:false};
 return {summary,rows};
}
if(import.meta.main){
 const {summary,rows}=collect(process.argv.slice(2));
 const raw=JSON.stringify(summary,null,2)+'\n';
 const sha=createHash('sha256').update(raw).digest('hex');
 const file=f=>new URL('../'+f,import.meta.url);
 const updates=[
  ['public/recorded-batches.mjs',/^export const routeRows=.*;$/m,'export const routeRows='+JSON.stringify(rows)+';'],
  ['scripts/release-readiness.mjs',/'test\/rc82-live.json': '[0-9a-f]{64}'/,"'test/rc82-live.json': '"+sha+"'"]
 ].map(([f,pattern,line])=>{
   const src=readFileSync(file(f),'utf8');
   assert.ok(pattern.test(src));
   return [file(f),src.replace(pattern,line)];
 });
 writeFileSync(file('test/rc82-live.json'),raw);
 for(const [f,s] of updates)writeFileSync(f,s);
}
