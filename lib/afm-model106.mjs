// One detached object per proposal. The controller separately binds the
// entire baseline, untouched objects and the actual pre/post inventories.
import {isDeepStrictEqual as same} from 'node:util';
import {operations} from '../public/afm-operations.mjs';

const forms=['Address list','Rule list','Firewall policy'].map(task=>operations.find(op=>op.task===task));
const levels=['afm','asm','avr','gtm','ltm'];
const stock=['all','defaults','management'].map(name=>
 'security firewall rule-list /Common/_sys_self_allow_'+name+' { }\n').join('');
const check=(ok,error='AFM_INVENTORY')=>{if(!ok)throw Error(error)};

export function afmRow(command){
 if(typeof command!=='string'||!/^[A-Za-z0-9_./{} -]{1,512}$/.test(command))return null;
 for(const op of forms){
  const input=op.parse(command);
  if(!input||op.compile(input)!==command)continue;
  const {module,task,kind}=op;
  return {module,task,kind,...input,command,key:kind+' '+input.object,create:true,extension:true,family:'afm'};
 }
 return null;
}
function indexOf(row){
 const parsed=afmRow(row?.command);
 check(parsed&&same(row,parsed),'AFM_ROW');
 return forms.findIndex(op=>op.kind===parsed.kind);
}
export function afmUndo(row,command){
 try{
  indexOf(row);
  return command==='delete '+row.key;
 }catch{return false}
}

const bodies=[
 ['addresses { ',' }'],
 ['rules { qa_allow { action accept ip-protocol tcp source { address-lists { ',' } } } }'],
 ['rules { qa_filter { rule-list ',' } }']
];
const listing=(row,index)=>row.key+' { '+bodies[index][0]+row.value+bodies[index][1]+' }';
function parseEntry(line,index){
 const op=forms[index];
 check(op&&line.startsWith(op.kind+' '));
 const [left,right]=bodies[index];
 const open=line.indexOf(' { ');
 check(open>op.kind.length+1);
 const object=line.slice(op.kind.length+1,open);
 const value=line.slice(open+3+left.length,-2-right.length);
 let command;
 try{command=op.compile({object,value})}catch{throw Error('AFM_INVENTORY')}
 const row=afmRow(command);
 check(row&&listing(row,index)===line);
 return row;
}

// The helper emits at most one complete entry for each of the three
// families in order. Require a marker even for an empty namespace.
function inventory(row,text){
 check(typeof text==='string'&&text.length>0&&text.length<=65536);
 const normalized=text.replaceAll('\r\n','\n');
 check(!/[^A-Za-z0-9_./{}# \t\n-]/.test(normalized));
 const parts=normalized.split('\n# studio-afm '+row.key+'\n'+stock);
 check(parts.length===2,'AFM_NAMESPACE');
 const tokens=parts[0].trim().split(/\s+/),seen=new Set(),active=[];
 for(let at=0;at<tokens.length;at+=7){
  const [sys,kind,name,left,key,level,right]=tokens.slice(at,at+7);
  check(sys==='sys'&&kind==='provision'&&/^[a-z][a-z0-9-]*$/.test(name)&&!seen.has(name)&&
   left==='{'&&key==='level'&&['nominal','none'].includes(level)&&right==='}','AFM_PROVISIONING');
  seen.add(name);
  if(level==='nominal')active.push(name);
 }
 check(same(active.sort(),levels),'AFM_PROVISIONING');
 const records=parts[1]?parts[1].split('\n'):[];
 if(records.at(-1)==='')records.pop();
 check(records.length<=forms.length);
 const chain=records.map(parseEntry);
 const base=parts[0]+'\n';
 for(const [i,item] of chain.entries()){
  check(!i||item.value===chain[i-1].object,'AFM_DEPENDENCY');
  check(forms[i].readback(item,base+records.join('\n')+'\n'),'AFM_READBACK');
 }
 return {base,chain};
}

function derive(row,index,before){
 const {base,chain}=before;
 check(!chain.some(r=>r.key.toLowerCase()===row.key.toLowerCase()),'AFM_EXISTS');
 check(chain.length===index&&(!index||chain.at(-1).object===row.value),'AFM_DEPENDENCY');
 // The typed inverse expects a sequence of prerequisite rows. Reconstruct
 // those only from the inspected listing, never from the requested change.
 const undo=forms[index].inverse(row,base,chain);
 check(afmUndo(row,undo),'AFM_INVERSE');
 return undo;
}
function recover(row,index,post,command){
 check(afmUndo(row,command),'AFM_INVERSE');
 check(post.chain.length===index+1&&same(post.chain[index],row),'AFM_READBACK');
 const restored={base:post.base,chain:post.chain.slice(0,-1)};
 check(derive(row,index,restored)===command,'AFM_INVERSE');
 return restored;
}
export function afmQualify(rows,text){
 check(Array.isArray(rows)&&rows.length===1,'AFM_SINGLE_OPERATION');
 const [row]=rows,index=indexOf(row),before=inventory(row,text);
 const undo=derive(row,index,before);
 const projected=before.base+'# studio-afm '+row.key+'\n'+stock+[...before.chain,row].map(listing).join('\n')+'\n';
 const restored=recover(row,index,inventory(row,projected),undo);
 check(same(before,restored),'AFM_ROLLBACK');
 return [undo];
}
export function afmReadback(row,text,command){
 const index=indexOf(row);
 recover(row,index,inventory(row,text),command);
 return true;
}
