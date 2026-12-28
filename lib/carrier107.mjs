// Detached, single-object candidates only. The scope below is for lab
// comparison. A matching projection grants no deployment authority.
import {isDeepStrictEqual as same} from 'node:util';
import {operations} from '../public/access-operations.mjs';

const lsn='ltm lsn-pool',pem='pem policy',fps='security anti-fraud profile';
const forms=operations.filter(op=>[lsn,pem,fps].includes(op.kind));
const combined='apm,asm,cgnat,fps,ltm,pem';
const services='asm,avr,cgnat,ltm,pem,sslo';
const profiles=new Map([
 ['LSN pool',['asm,cgnat,ltm',combined,'cgnat,ltm,pem']],
 ['Translation settings',[services,combined,'cgnat,ltm,pem']],
 ['Enforcement policy',[services,combined,'cgnat,ltm,pem']],
 ['Protection profile',['apm,dos,fps,lc,ltm',combined,'fps,ltm']]
]);
const check=(ok,code='CARRIER_INVENTORY')=>{if(!ok)throw Error(code)};
const reserved=/^(?:recursive|glob|regex)$/i;

export function carrierRow(command){
 if(typeof command!=='string'||!/^[A-Za-z0-9_./{} -]{1,512}$/.test(command))return null;
 for(const op of forms){
  const input=op.parse(command);
  if(!input||op.compile(input)!==command)continue;
  const {module,task,kind}=op;
  if(reserved.test(input.object.slice(8))||(kind===pem&&reserved.test(input.value)))return null;
  return {module,task,kind,...input,command,key:kind+' '+input.object,create:true,extension:true,family:'carrier'};
 }
 return null;
}

function operation(row){
 const parsed=carrierRow(row?.command);
 check(parsed&&same(parsed,row),'CARRIER_ROW');
 return forms.find(op=>op.kind===parsed.kind&&op.task===parsed.task);
}
export function carrierUndo(row,command){
 try{
  operation(row);
  return command==='delete '+row.key;
 }catch{return false}
}

function expected(row){
 if(row.kind===fps)return 'description '+row.value;
 if(row.kind===pem)return 'status enabled rules { '+row.value+' { precedence 10 gate-status enabled } }';
 const members='members { '+row.value+' }';
 return row.task==='LSN pool'?members:'mode napt '+members+' translation-port-range 4000-5000 client-connection-limit 100';
}
const marker=row=>'# studio-carrier '+row.key+'\n';
const entry=row=>row.key+' { '+expected(row)+' }\n';

// Require a successful recursive read for the selected namespace, even
// when it is empty. The candidate scope excludes other pools (including
// overlapping translations), policy references and existing profiles.
function inventory(row,raw){
 check(typeof raw==='string'&&raw.length>0&&raw.length<=65536);
 const text=raw.replaceAll('\r\n','\n');
 check(!/[^A-Za-z0-9_./{}# \t\n-]/.test(text));
 const parts=text.split('\n'+marker(row));
 check(parts.length===2,'CARRIER_NAMESPACE');
 const tokens=parts[0].trim().split(/\s+/),active=[],seen=new Set();
 for(let i=0;i<tokens.length;i+=7){
  const [sys,kind,id,left,key,level,right]=tokens.slice(i,i+7);
  check(sys==='sys'&&kind==='provision'&&/^[a-z][a-z0-9-]*$/.test(id)&&!seen.has(id)&&
   left==='{'&&key==='level'&&(level==='nominal'||level==='none')&&right==='}','CARRIER_PROVISIONING');
  seen.add(id);
  if(level==='nominal')active.push(id);
 }
 check(profiles.get(row.task)?.includes(active.sort().join(',')),'CARRIER_PROVISIONING');
 const listing=parts[1];
 check(!listing||listing===entry(row),'CARRIER_READBACK');
 return {levels:parts[0]+'\n',listing};
}

function derive(op,row,initial){
 check(!initial.listing,'CARRIER_EXISTS');
 const undo=op.inverse(row,initial.levels);
 check(carrierUndo(row,undo),'CARRIER_INVERSE');
 return undo;
}
function recover(op,row,post,undo){
 check(carrierUndo(row,undo),'CARRIER_INVERSE');
 check(post.listing&&op.readback(row,post.levels+post.listing),'CARRIER_READBACK');
 const restored={levels:post.levels,listing:''};
 check(derive(op,row,restored)===undo,'CARRIER_INVERSE');
 return restored;
}
export function carrierQualify(rows,base){
 check(Array.isArray(rows)&&rows.length===1,'CARRIER_SINGLE_OPERATION');
 const [row]=rows,op=operation(row),initial=inventory(row,base);
 const undo=derive(op,row,initial);
 const post=inventory(row,initial.levels+marker(row)+entry(row));
 check(same(initial,recover(op,row,post,undo)),'CARRIER_ROLLBACK');
 return [undo];
}
export function carrierReadback(row,post,undo,base){
 const op=operation(row),restored=recover(op,row,inventory(row,post),undo);
 if(base!==undefined)check(same(inventory(row,base),restored),'CARRIER_DRIFT');
 return true;
}
