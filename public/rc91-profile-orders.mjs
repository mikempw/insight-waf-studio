// Rebuild the listener from the selected tokens. Only the fixed stock
// service can carry a recorded comparison. The offline parser also runs
// independently on edited drafts without borrowing the example result.
import {faststackVectors} from './rc91-faststack-vectors.mjs';

const names={t:'TCP',h:'HTTP',c:'Client SSL',s:'Server SSL'};
const shapes={thcs:'Client and server',thc:'Client only',ths:'Server only',th:'Neither side'};
const settings={front:'clientside',back:'serverside',all:'all',bare:'bare name',empty:'empty braces'};
const labels={all:'Explicit settings',http:'Bare HTTP',tcp:'Bare TCP',both:'Bare TCP and HTTP'};
const orderLabel=order=>[...order].map(k=>names[k]).join(' → ');
const expand=keys=>keys?[...keys].flatMap(k=>expand(keys.replace(k,'')).map(s=>k+s)):[''];
function build(){
 const [node,pool,original]=faststackVectors().find(r=>r.id==='bridge-stock').commands;
 const before=original.split(' profiles add ')[0]+' profiles add { ';
 const after=' } source-address-translation { type automap }';
 const rows=[];
 function add(shape,order,form,description,tokens){
  const id='order-'+order+'-'+form;
  const commands=Object.freeze([node,pool,before+tokens.join(' ')+after]);
  rows.push(Object.freeze({shape,order,form,id,key:id,kind:id,group:shape,source:'order',
   label:description,commands}));
 }
 for(const shape of Object.keys(shapes))for(const order of expand(shape)){
  for(const [form,title] of Object.entries(labels)){
   const tokens=[...order].map(k=>{
    if(k==='c')return '/Common/clientssl { context clientside }';
    if(k==='s')return '/Common/serverssl { context serverside }';
    const name=names[k].toLowerCase();
    return '/Common/'+name+(form===name||form==='both'?'':' { context all }');
   });
   add(shape,order,form,title,tokens);
  }
  if(!['thc','ths','thcs','thsc'].includes(order))continue;
  const sides=order.slice(2);
  for(const a of Object.keys(settings))for(const b of sides.length===2?Object.keys(settings):[null]){
   const values=b?[a,b]:[a];
   if(values.every((v,i)=>v===(sides[i]==='c'?'front':'back')))continue;
   const form=[sides.length===2?sides:sides==='c'?'client':'server',...values].join('-');
   const description=values.map((v,i)=>names[sides[i]]+' · '+settings[v]).join(', ');
   const ssl=values.map((v,i)=>'/Common/'+(sides[i]==='c'?'clientssl':'serverssl')+
    (v==='bare'?'':v==='empty'?' { }':' { context '+settings[v]+' }'));
   add(shape,order,form,description,['/Common/tcp { context all }','/Common/http { context all }',...ssl]);
  }
 }
 return Object.freeze(rows);
}
export const orderVectors=build();

export function mountOrderPicker({pending,apply,get,diagram}){
 const node=(tag,text='')=>Object.assign(document.createElement(tag),{textContent:text});
 const section=node('details'),settings=node('div'),hint=node('p'),preview=node('pre'),map=node('div');
 section.id='vProfileOrder';
 settings.className='stackSettings';
 function select(id,title){
  const label=node('label',title),input=node('select');
  input.id='vOrder'+id;
  label.append(input);settings.append(label);
  return input;
 }
 const shape=select('Shape','TLS on this listener'),order=select('List','Profile order'),form=select('Form','Profile settings');
 const button=node('button','Verify profile order'),note=node('p');
 button.type='button';button.id='vOrderGenerate';preview.id='vOrderPreview';note.setAttribute('role','status');
 section.append(node('summary','Compare profile order and settings'),
  node('p','Try the same TCP service with different profile lists. A bare name omits its settings block. Check the result before changing your own configuration.'),
  settings,map,hint,preview,button,note);
 for(const [key,title] of Object.entries(shapes))shape.add(new Option(title,key));
 function current(){return get('order-'+order.value+'-'+form.value)}
 function display(){
  const row=current();
  map.replaceChildren(diagram(row));
  hint.textContent='Only the listener profiles vary. The example creates a node, pool and listener. Its rollback deletes them in reverse order.';
  preview.textContent=row.text;
  note.textContent='';
 }
 function forms(choice){
  const rows=orderVectors.filter(row=>row.order===order.value);
  form.replaceChildren(...rows.map(row=>new Option(row.label,row.form)));
  form.value=rows.some(row=>row.form===choice)?choice:'http';
  display();
 }
 function orders(selected,choice){
  const list=expand(shape.value);
  order.replaceChildren(...list.map(k=>new Option(orderLabel(k),k)));
  order.value=list.includes(selected)?selected:shape.value;
  forms(choice);
 }
 function changed(){pending();note.textContent='Preview only. Verify this selection to replace the current draft.'}
 shape.onchange=()=>{orders(shape.value,form.value);changed()};
 order.onchange=()=>{forms(form.value);changed()};
 form.onchange=()=>{display();changed()};
 button.onclick=async()=>{
  if(button.disabled)return;
  button.disabled=true;
  try{if(await apply(current()))note.textContent='The editor contains the selected profiles and their rollback.'}
  catch{note.textContent='Could not verify the selection. Check the inputs and try again.'}
  finally{button.disabled=false}
 };
 orders('thcs','http');
 return {section,sync(row){
  section.open=true;
  shape.value=row.shape;
  orders(row.order,row.form);
 }};
}
