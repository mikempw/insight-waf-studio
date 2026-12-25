// Supplemental validation-only batches. Keep the exact generated undo for
// membership edits separate from the original hand-written comparisons.
import {editVectors} from './rc91-edit-vectors.mjs';
export function restoreVectors(){
 if(arguments.length)throw Error('Fixed transactions only');
 const rows=new Map(editVectors().map(r=>[r.id,r.commands]));
 const out=[];
 const add=(id,...commands)=>out.push(Object.freeze({id,commands:Object.freeze(commands)}));
 const last=id=>rows.get(id).at(-1);
 for(const op of ['add','remove'])add(op+'-generated',...rows.get(op+'-forward'),last('replace-reverse'));
 for(const [issue,reverse] of [
  ['ratio-zero','ratio-reverse'],['monitor-missing','monitor-reverse'],
  ['protocol-only','protocol-reverse'],['profile-only','protocol-reverse'],
  ['snat-missing','snat-reverse']
 ])add(issue+'-restored',...rows.get(issue),last(reverse));
 const setup=rows.get('service-forward');
 const member='/Common/qa_backend_b:8080';
 const primary='/Common/qa_backend_a:8080';
 const change='modify ltm pool /Common/qa_origin members modify { ';
 const item=(name,value)=>name+' { '+value+' }';
 const patch=(value,a='')=>change+(a?item(primary,a)+' ':'')+item(member,value)+' }';
 const both=patch('priority-group 15 ratio 3','ratio 4');
 add('multi-forward',...setup,both);
 add('multi-generated',...setup,both,patch('priority-group 5 ratio 1','ratio 2'));
 add('multi-wrong',...setup,both,patch('priority-group 5 ratio 1'));
 for(const [key,original,next] of [
  ['session','user-enabled','user-disabled'],['state','user-up','user-down'],
  ['connection-limit','35','80']
 ]){
  const before=setup.map(s=>s.replace(member+' { priority-group 5 ratio 1 }',member+' { priority-group 5 ratio 1 '+key+' '+original+' }'));
  const edit=patch(key+' '+next);
  add(key+'-forward',...before,edit);
  add(key+'-generated',...before,edit,patch(key+' '+original));
 }
 return Object.freeze(out);
}
