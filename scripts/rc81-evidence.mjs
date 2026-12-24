import {profileCases,suite81} from '../test/rc81-profiles.mjs';
import {lstatSync,readFileSync,readdirSync,realpathSync,writeFileSync} from 'node:fs';
import {join,isAbsolute} from 'node:path';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';

export function pairedProfiles(dir,now=Date.now()){
 assert.ok(isAbsolute(dir)&&realpathSync(dir)===dir&&lstatSync(dir).isDirectory());
 const profiles=['asm,ltm','apm,ltm'];
 const names=profiles.map(m=>'editor-'+m+'.json');
 assert.deepEqual(readdirSync(dir).sort(),names.toSorted());
 const rows=profileCases(),accepted=rows.map(r=>r.id+'/'+r.stage);
 let last=now-3600000;
 for(const [i,name] of names.entries()){
  const path=join(dir,name),st=lstatSync(path);
  assert.ok(st.isFile()&&st.nlink===1&&st.size>0&&st.size<16384&&st.mtimeMs>=last&&st.mtimeMs<=now);
  last=st.mtimeMs;
  const raw=readFileSync(path,'utf8'),row=JSON.parse(raw);
  assert.equal(raw,JSON.stringify(row));
  assert.deepEqual(row,{result:'OBSERVED',version:'17.5.1.6',build:'0.0.25',modules:profiles[i],
    risk:'REVIEW',explicitTag:'TAG_01070061',suite:suite81,accepted,unchanged:true,
    outcome:'VALIDATED_ONLY',rollbackVerified:false,deploymentEnabled:false});
 }
 return {recordedAt:new Date(last).toISOString(),version:'17.5.1.6',build:'0.0.25',profiles,suite:suite81,
  acceptedPerProfile:accepted,batches:rows.length*profiles.length,negativeControls:profiles.length,
  validationOnly:true,rollbackVerified:false,runtimeRestorations:0,deploymentEnabled:false};
}

if(import.meta.main){
 assert.equal(process.argv.length,3);
 const report=pairedProfiles(process.argv[2]);
 const raw=JSON.stringify(report,null,2)+'\n';
 const sha=createHash('sha256').update(raw).digest('hex');
 const file=f=>new URL('../'+f,import.meta.url);
 const rows=profileCases().map(({id,stage,commands})=>({id,kind:stage.endsWith('-cleanup')?'cleanup':'change',commands}));
 const updates=[
  ['public/recorded-batches.mjs',/^export const profileRows=.*;$/m,'export const profileRows='+JSON.stringify(rows)+';'],
  ['public/readiness.mjs',/^export const profileRun=.*;$/m,'export const profileRun='+JSON.stringify(report)+';'],
  ['scripts/release-readiness.mjs',/'test\/rc81-live.json': '[0-9a-f]{64}'/,"'test/rc81-live.json': '"+sha+"'"]
 ].map(([f,pattern,line])=>{
   const src=readFileSync(file(f),'utf8');
   assert.ok(pattern.test(src));
   return [file(f),src.replace(pattern,line)];
 });
 writeFileSync(file('test/rc81-live.json'),raw);
 for(const [f,s] of updates)writeFileSync(f,s);
}
