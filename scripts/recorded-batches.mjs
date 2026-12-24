// Derive the static lab example index from the same suites as the paired receipts.
// Only fixed synthetic lab commands are included. No controller data is read.
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
import {services} from '../test/rc63-services.mjs';
import {inverses} from '../test/rc70-inverse.mjs';
import {checkpointCases,resumeCases} from '../test/rc72-resume.mjs';
import {dual} from '../test/rc29-network.mjs';
import {recoveryTable} from '../test/rc29-rehearsal.mjs';

export function generateIndex(){
 const lines=[],groups=new Map();
 for(const [file,generate] of [['rc63-live',services],['rc70-live',inverses],['rc72-live',resumeCases],['rc72-controller',checkpointCases]]){
  const cases=generate();
  const digest=createHash('sha256').update(JSON.stringify(cases.map(c=>c.commands))).digest('hex');
  const rows=JSON.parse(readFileSync(new URL('../test/'+file+'.json',import.meta.url)));
  assert.deepEqual(rows.map(row=>row.modules).sort(),['apm,ltm','asm,ltm']);
  for(const row of rows){
   assert.deepEqual(row,{result:'OBSERVED',version:'17.5.1.6',build:'0.0.25',modules:row.modules,
    risk:'REVIEW',explicitTag:'TAG_01070061',suite:digest,accepted:cases.map(c=>c.id+'/'+c.stage),
    unchanged:true,outcome:'VALIDATED_ONLY',rollbackVerified:false,deploymentEnabled:false});
  }
  for(const {commands,stage} of cases){
   const indexes=commands.map(line=>{
    assert.ok(/^((create|modify|delete) (net|ltm) )/.test(line)&&!line.includes('\n'));
    if(!lines.includes(line))lines.push(line);
    return lines.indexOf(line);
   });
   const key=indexes.join(',');
   const cleanup=stage.endsWith('-cleanup');
   if(groups.has(key))assert.equal(groups.get(key).cleanup,cleanup);
   groups.set(key,{indexes,cleanup});
  }
 }
 assert.equal(groups.size,81);
 return {lines,groups:[...groups.values()],negative:[dual[0],...recoveryTable()[1]]};
}
if(import.meta.main)console.log(JSON.stringify(generateIndex()));
