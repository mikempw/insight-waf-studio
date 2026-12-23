import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,mkdtempSync,writeFileSync,rmSync,unlinkSync,realpathSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {summarize} from '../scripts/qualification-snapshot.mjs';

function samples(t){
 const dir=realpathSync(mkdtempSync(join(tmpdir(),'sample-')));
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 for(const name of ['rc63-live','rc70-live','rc72-live','rc72-controller']){
  const rows=JSON.parse(readFileSync(new URL(name+'.json',import.meta.url)));
  for(const row of rows)writeFileSync(join(dir,name+'-'+row.modules+'.json'),JSON.stringify(row));
 }
 return {dir,now:Date.now()+1000};
}
test('distinguish unique commands, repeated validation attempts and committed recovery',t=>{
 const {dir,now}=samples(t);
 const result=summarize(dir,now);
 assert.equal(result.batches,176);
 assert.equal(result.uniqueInputs,81);
 assert.equal(result.negativeControls,8);
 assert.equal(result.cleanup,96);
 assert.equal(result.independentInverse,32);
 assert.equal(result.service,48);
 assert.equal(result.validationOnly,true);
 assert.equal(result.deploymentEnabled,false);
 assert.equal(result.rollbackVerified,false);
 assert.throws(()=>summarize(dir,now+3600000));
});
test('no partial credit for missing controls, alternate build, wrong order, duplicates or unsupported claims',t=>{
 const {dir,now}=samples(t);
 const file=join(dir,'rc70-live-asm,ltm.json');
 const raw=readFileSync(file,'utf8'),row=JSON.parse(raw);
 for(const change of [{version:'other'},{build:'0.0.24'},{suite:'a'.repeat(64)},
  {unchanged:false},{accepted:row.accepted.toReversed()},{explicitTag:'CLEAN'},
  {rollbackVerified:true},{deploymentEnabled:true},{modules:'apm,ltm'},{extra:'private'}]){
  writeFileSync(file,JSON.stringify({...row,...change}));
  assert.throws(()=>summarize(dir,now));
 }
 writeFileSync(file,raw.replace('{','{"result":"UNKNOWN",'));
 assert.throws(()=>summarize(dir,now));
 unlinkSync(file);
 assert.throws(()=>summarize(dir,now));
});
