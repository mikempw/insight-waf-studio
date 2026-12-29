// Standalone typed commands with measured, separately validated recovery.
// Neither object names nor inverse text are derived from device output.
import {isDeepStrictEqual as same} from 'node:util';
import {detachedInventory} from './detached107-inventory.mjs';
import {linkedInventory} from './linked107-inventory.mjs';
import {inventory as cacheInventory} from './cache107-inventory.mjs';
import {protectionRow} from './protection107.mjs';
import {requireBatch107} from './qualification107.mjs';
const check=ok=>{if(!ok)throw Error('PAIRED_SCOPE')};
function create(id,module,task,kind,name,params){
 const object='/Common/'+name,key=kind+' '+object;
 return {module,task,kind,object,key,command:'create '+key+' '+params,extension:true,create:true,family:'paired107',id};
}
const choices=[
 [create('cache','ltm-dns','Cache','ltm dns cache transparent','studio_cache','description Regional')],
 [create('resolver','ltm-dns','Resolver','ltm dns cache resolver','studio_resolver','description Regional')],
 [create('app','app','Application service','sys application service','qa_app','template none')],
 [create('dos','afm','DoS profile','security dos profile','qa_dos','description qa')],
 [create('linked','apm','Access policy','apm policy access-policy','qa_access','type access-policy'),
  create('linked','apm','Access profile','apm profile access','qa_ap','access-policy /Common/qa_access log-settings add { /Common/default-log-setting }')]
];
export function pairedRows(lines){
 const batch=choices.find(rows=>same(lines,rows.map(r=>r.command)));
 return batch?structuredClone(batch):null;
}
export function pairedUndo(rows){
 if(rows?.length===1&&rows[0]?.family==='protection'){
  const row=protectionRow(rows[0].command);
  check(row&&same(rows,[row]));
 }else check(choices.some(batch=>same(rows,batch)));
 return rows.toReversed().map(r=>'delete '+r.key+(r.id==='app'?'.app/qa_app':''));
}
export function requirePaired107(rows){
 const inverse=pairedUndo(rows);
 return requireBatch107(rows.map(r=>r.command),inverse);
}
export function pairedState(rows,raw,held){
 pairedUndo(rows);
 check(typeof held==='boolean'&&raw==='STUDIO107 '+rows[0].id+' apm,asm,ltm '+(held?'PRESENT':'ABSENT')+' COMPLETE\n');
 return true;
}
export function pairedShell(rows){
 pairedUndo(rows);
 const {id,key}=rows[0];
 const script=id==='linked'?linkedInventory():['cache','resolver'].includes(id)?
  cacheInventory('empty').replace('cache_inventory()', 'empty_objects()')+'\n'+
  cacheInventory('retained-'+id).replace('cache_inventory()','retained_object()'):
  detachedInventory(id);
 return "paired_kind='"+id+"'\nobject='"+key+"'\n"+script;
}
