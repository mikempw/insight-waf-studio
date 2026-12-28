// Isolated five-module profile. One create per transaction. A Wide IP may
// consume one existing fallback A pool, never an uncommitted sibling row.
// The caller binds the complete preimage and untouched-object digest.
import {isDeepStrictEqual as same} from 'node:util';
import {operations} from '../public/dns-operations.mjs';

const dc='gtm datacenter',pool='gtm pool a',wide='gtm wideip a';
const forms=operations.filter(op=>[dc,pool,wide].includes(op.kind));
const check=(ok,code='GTM_INVENTORY')=>{if(!ok)throw Error(code)};
const reserved=name=>/^\/Common\/(?:recursive|glob|regex|all|none|default)$/i.test(name);
const marker=kind=>'# studio-gtm '+kind+' COMPLETE\n';

export function gtmRow(command){
 if(typeof command!=='string'||!/^[a-zA-Z0-9_.\/{} -]{1,512}$/.test(command))return null;
 for(const op of forms){
  const input=op.parse(command);
  if(!input||op.compile(input)!==command||reserved(input.object)||reserved(input.value))continue;
  const {kind,module,task}=op;
  return {...input,command,kind,module,task,key:kind+' '+input.object,extension:true,family:'gtm',create:true};
 }
 return null;
}
function operation(row){
 const parsed=gtmRow(row?.command);
 check(parsed&&same(parsed,row),'GTM_ROW');
 return forms.find(o=>o.kind===parsed.kind);
}
export function gtmUndo(row,command){
 try{
  operation(row);
  return command==='delete '+row.key;
 }catch{return false}
}
function image(row){
 if(row.kind===dc)return 'description '+row.value;
 if(row.kind===pool)return 'fallback-ip '+row.value+' load-balancing-mode fallback-ip';
 return 'pools { '+row.value+' { order 0 } }';
}
const listing=db=>Array.from(db,([key,fields])=>key+' { '+fields+' }\n').join('');
function inventory(row,raw){
 check(typeof raw==='string'&&raw.length>0&&raw.length<=65536);
 const text=raw.replaceAll('\r\n','\n'),end=marker(row.kind);
 check(text.endsWith('\n'+end),'GTM_NAMESPACE');
 const data=text.slice(0,-end.length);
 check(!/[^A-Za-z0-9_.\/{} \t\n-]/.test(data));
 const db=new Map(),active=[];
 const dependency=row.kind===wide?pool+' '+row.value:null;
 for(let i=0;i<data.length;){
  if(data[i]==='\n'){i++;continue}
  const open=data.indexOf('{',i);
  check(open>i&&open-i<=256);
  const header=data.slice(i,open);
  check(/^(?:sys provision [a-z][a-z0-9-]*|gtm (?:pool a|wideip a|datacenter) \/?Common\/[a-zA-Z0-9_.-]+) $/.test(header));
  const key=header.trimEnd().replace(' Common/',' /Common/');
  check(!db.has(key),'GTM_DUPLICATE');
  let depth=1;
  for(i=open+1;i<data.length&&depth;i++){
   if(data[i]==='{')depth++;
   if(data[i]==='}')depth--;
   check(depth<=3);
  }
  check(depth===0&&data[i]==='\n'&&i-open<=512);
  let fields=data.slice(open+1,i-1).trim().replace(/\s+/g,' ').replaceAll(' Common/',' /Common/');
  if(key.startsWith('sys provision ')){
   check(fields==='level nominal'||fields==='level none','GTM_PROVISIONING');
   if(fields==='level nominal')active.push(key.slice('sys provision '.length));
  }else{
   check(key===row.key||key===dependency,'GTM_NAMESPACE');
   if(key.startsWith(pool+' ')){
    const match=/^(?:fallback-ip ([0-9.]+) load-balancing-mode fallback-ip|load-balancing-mode fallback-ip fallback-ip ([0-9.]+))$/.exec(fields);
    const parsed=match&&gtmRow('create '+key+' load-balancing-mode fallback-ip fallback-ip '+(match[1]??match[2]));
    check(parsed,'GTM_POOL');
    fields=image(parsed);
   }
   if(key===row.key)check(fields===image(row),'GTM_READBACK');
  }
  db.set(key,fields);
 }
 check(active.sort().join(',')==='afm,asm,avr,gtm,ltm','GTM_PROVISIONING');
 if(dependency)check(db.has(dependency),'GTM_DEPENDENCY');
 return db;
}
function inverse(op,row,initial){
 check(!initial.has(row.key),'GTM_EXISTS');
 const undo=op.inverse(row,listing(initial));
 check(gtmUndo(row,undo),'GTM_INVERSE');
 return undo;
}
function recover(op,row,post,undo){
 check(gtmUndo(row,undo),'GTM_INVERSE');
 check(post.has(row.key)&&op.readback(row,listing(post)),'GTM_READBACK');
 const prior=new Map(post);
 prior.delete(row.key);
 check(inverse(op,row,prior)===undo,'GTM_ROLLBACK');
 return prior;
}
export function gtmQualify(rows,base){
 check(Array.isArray(rows)&&rows.length===1,'GTM_SINGLE_OPERATION');
 const [row]=rows,op=operation(row),initial=inventory(row,base);
 const undo=inverse(op,row,initial);
 const desired=new Map(initial).set(row.key,image(row));
 const post=inventory(row,listing(desired)+marker(row.kind));
 check(same(initial,recover(op,row,post,undo)),'GTM_ROLLBACK');
 return [undo];
}
export function gtmReadback(row,text,undoCommand){
 const op=operation(row);
 recover(op,row,inventory(row,text),undoCommand);
 return true;
}
