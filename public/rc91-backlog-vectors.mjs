// All edits act on objects staged by the same validation-only transaction.
import {editVectors} from './rc91-edit-vectors.mjs';

export function backlogVectors(){
 if(arguments.length)throw Error('Fixed transactions only');
 const initial=editVectors()[0].commands.slice(0,4);
 const original={
  'queue-depth-limit':20,'queue-on-connection-limit':'disabled','queue-time-limit':300,
  'reselect-tries':1,'service-down-action':'none','slow-ramp-time':10
 };
 const proposed={
  'queue-depth-limit':40,'queue-on-connection-limit':'enabled','queue-time-limit':500,
  'reselect-tries':2,'service-down-action':'reselect','slow-ramp-time':30
 };
 const patch=fields=>Object.entries(fields).map(([k,v])=>k+' '+v).join(' ');
 initial[2]=initial[2].replaceAll('priority-group ','connection-limit 20 priority-group ')+' '+patch(original);
 const pool='modify ltm pool /Common/qa_origin ';
 const rows=[];
 function add(id,...edits){
  rows.push(Object.freeze({id,commands:Object.freeze([...initial,...edits.map(fields=>pool+patch(fields))])}));
 }
 add('setup');
 for(const [name,key] of Object.entries({depth:'queue-depth-limit',toggle:'queue-on-connection-limit',time:'queue-time-limit',
    retry:'reselect-tries',down:'service-down-action',ramp:'slow-ramp-time'})){
  const edit={[key]:proposed[key]};
  add(name+'-edit',edit);
  add(name+'-inverse',edit,{[key]:original[key]});
 }
 for(const [name,keys] of [['queue',Object.keys(original).slice(0,3)],['policy',Object.keys(original).slice(3)],['all',Object.keys(original)]]){
  const select=(source,fields)=>Object.fromEntries(fields.map(key=>[key,source[key]]));
  const edit=select(proposed,keys);
  add(name+'-edit',edit);
  add(name+'-inverse',edit,select(original,keys));
  add(name+'-partial',edit,select(original,keys.slice(0,-1)));
 }
 for(const [name,key,value] of [
  ['invalid-toggle','queue-on-connection-limit','invalid'],['invalid-action','service-down-action','invalid'],
  ['negative-depth','queue-depth-limit',-1],['negative-time','queue-time-limit',-1],
  ['negative-ramp','slow-ramp-time',-1],['excess-retries','reselect-tries',65536],
  ['maximum-retries','reselect-tries',65535],['large-time','queue-time-limit',65536],
  ['large-depth','queue-depth-limit',65536],['large-ramp','slow-ramp-time',65536],
  ['zero-time','queue-time-limit',0],['zero-depth','queue-depth-limit',0],
  ['maximum-depth','queue-depth-limit',4294967295],['maximum-time','queue-time-limit',4294967295],
  ['maximum-ramp','slow-ramp-time',4294967295]
 ])add(name,{[key]:value});
 return Object.freeze(rows);
}
