import {controllerUndo} from './rc49-service.mjs';
import {services} from './rc63-services.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
import {dualUndo} from './rc29-network.mjs';
import {inverses} from './rc70-inverse.mjs';

// Model loss of the cleanup controller after each confirmed deletion.
// Build only the remaining objects. Never replay an already completed delete.
export function resumeCases(){
 const rows=[],seen=new Set();
 for(const {id,commands} of inverses().filter(row=>row.stage==='post')){
  for(let n=1;n<dualUndo.length;n++){
   const undo=dualUndo.slice(n);
   const remaining=commands.filter(c=>undo.includes('delete '+c.split(' ').slice(1,4).join(' ')));
   assert.equal(remaining.length,undo.length);
   const key=JSON.stringify(remaining);
   if(seen.has(key))continue;
   seen.add(key);
   const name=(n>=6?'shared':id.slice(0,2))+'-after-'+n;
   rows.push({id:name,stage:'residual',commands:remaining,undo},
    {id:name,stage:'resume-cleanup',commands:remaining.concat(undo)});
  }
 }
 assert.equal(rows.length,24);
 assert.equal(createHash('sha256').update(JSON.stringify(rows.map(row=>row.commands))).digest('hex'),
  '950ed121542cbe4b1cf092a80ec0a246cf7e70c11cdee5896e651b398e3b43eb');
 return rows;
}

// The attended controller reverts priority first, then walks its snapshots
// backwards. Its node and VLAN order differs from the generated script.
export function checkpointCases(){
 const rows=[];
 for(const {id,commands} of services().filter(row=>row.stage==='setup'&&row.id.endsWith('-http'))){
  for(let n=1;n<8;n++){
   if(n>=6&&id==='v6-http')continue;
   const remaining=commands.slice(0,8-n),manual=controllerUndo.slice(n);
   const undo=dualUndo.filter(c=>manual.includes(c));
   const name=(n>=6?'shared':id.slice(0,2))+'-after-'+n;
   assert.deepEqual(remaining.toReversed().map(c=>'delete '+c.split(' ').slice(1,4).join(' ')),manual);
   rows.push({id:name,stage:'checkpoint',commands:remaining,undo,manual},
    {id:name,stage:'controller-cleanup',commands:remaining.concat(manual)});
  }
 }
 assert.equal(rows.length,24);
 assert.equal(createHash('sha256').update(JSON.stringify(rows.map(row=>row.commands))).digest('hex'),
  '6f8f18e298727db1d85f57e9e0d071b50844273bdb4135d28bc9f1846de3d73d');
 return rows;
}
