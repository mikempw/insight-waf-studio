// Generate the small declaration dictionary from the pinned HTTPS service
// cases. The browser package contains neither device data nor trial outcomes.
import assert from 'node:assert/strict';
import {prepareFull,selectCases} from '../test/ve-corpus.mjs';
import {stacks} from '../test/rc91-stacks.mjs';

export async function serviceTemplates(){
 await prepareFull();
 const catalog=Array.from({length:7},(_,i)=>selectCases('rc88-full-asm-'+i)).flat();
 const source=stacks(catalog),lines=[];
 assert.equal(source.length,64);
 const rows=source.map(({index,text,module},i)=>{
  assert.equal(index,i);
  const [label,target]=module.split('/missing-');
  const expected=['ltm','tls',...['asm','apm','afm','gtm','net'].filter((_,bit)=>i&(2<<bit))];
  assert.equal(label,expected.join('+'));
  if(i%2){
   assert.ok(['pool','asm','apm','afm'].includes(target));
   assert.equal(text.split('/Common/st91_missing').length,2);
  }else{
   assert.equal(target,undefined);
   assert.ok(!text.includes('/Common/st91_missing'));
  }
  const declarations=text.slice(0,-1).split('\n').map(line=>{
   if(!lines.includes(line))lines.push(line);
   return lines.indexOf(line);
  });
  return [label,target??null,declarations];
 });
 return '// Generated from fixed synthetic services by scripts/rc91-service-builder.mjs.\n'+
  'export const lines=Object.freeze('+JSON.stringify(lines,null,1)+');\n'+
  'export const services=[\n'+rows.map(row=>JSON.stringify(row)).join(',\n')+
  '\n].map(([label,target,ids])=>Object.freeze([label,target,Object.freeze(ids)]));\nObject.freeze(services);\n';
}
if(import.meta.main)process.stdout.write(await serviceTemplates());
