// Offline model only. The 1.06 survey discarded its transactions. Nothing
// here proves authority, visibility, absence of external references, group
// membership, failover behavior or restoration of an appliance.
import {isDeepStrictEqual as same} from 'node:util';
import {operations} from '../public/platform-operations.mjs';

const partition='auth partition',device='cm device-group',traffic='cm traffic-group';
const forms=operations.filter(op=>[partition,device,traffic].includes(op.kind));
const markers=new Map([
 [partition,'Common'],[device,'/Common/device_trust_group'],[traffic,'/Common/traffic-group-local-only']
]);
const bodyFor=new Map([
 [partition,'default-route-domain 0'],[device,'type sync-only'],[traffic,'description qa']
]);
const check=(condition,code='EMPTY_INVENTORY')=>{if(!condition)throw Error(code)};
const stock=(kind,name)=>name===markers.get(kind)||
 (kind===traffic&&name==='/Common/traffic-group-1')||
 (kind===device&&(/^\/Common\/datasync-device-[A-Za-z0-9_.-]+-dg$/.test(name)||name==='/Common/datasync-global-dg'||name==='/Common/gtm'));

export function emptyRow(command){
 if(typeof command!=='string'||!/^[A-Za-z0-9_./ -]{1,256}$/.test(command))return null;
 for(const op of forms){
  const input=op.parse(command);
  if(!input||op.compile(input)!==command)continue;
  if(op.kind===device&&/^\/Common\/(?:datasync-device-.*-dg|gtm)$/i.test(input.object))return null;
  const {module,task,kind}=op;
  return {module,task,kind,command,...input,key:kind+' '+input.object,create:true,candidateOnly:true};
 }
 return null;
}
function operation(row){
 const parsed=emptyRow(row?.command);
 check(parsed&&same(parsed,row),'EMPTY_ROW');
 return forms.find(op=>op.kind===parsed.kind);
}
export function emptyUndo(row,command){
 try{
  operation(row);
  return command==='delete '+row.key;
 }catch{return false}
}

// Sanitized contract: sys provision levels, one object family, its stock
// marker(s), and the complete body of the new object if present. Stock CM
// markers are names only. Reject unrecognized families and nested content.
// The complete device snapshot and untouched-object digest must be checked
// independently. Never strip references or settings from the target body.
function inventory(row,raw){
 check(typeof raw==='string'&&raw.length>0&&raw.length<=16777216);
 const text=raw.replaceAll('\r\n','\n');
 check(!/[^A-Za-z0-9_.\/{} \n\t-]/.test(text));
 const db=new Map(),seen=new Set();
 let active=0;
 for(let i=0;i<text.length;){
  if(text[i]==='\n'){i++;continue}
  const start=text.indexOf('{',i);
  check(start>i&&start-i<=512);
  const match=/^(sys provision|auth partition|cm device-group|cm traffic-group)[ \t]+([A-Za-z0-9_.\/-]+)[ \t]+$/.exec(text.slice(i,start));
  check(match);
  const [,kind,token]=match;
  const end=text.indexOf('}',start+1);
  check(end>start&&end-start<=256&&(end+1===text.length||text[end+1]==='\n'));
  const body=text.slice(start+1,end).trim().replace(/[ \n\t]+/g,' ');
  check(!body.includes('{'));
  const name=token.replace(/^Common\//,'/Common/'),key=kind+' '+name,lower=key.toLowerCase();
  check(!seen.has(lower),'EMPTY_DUPLICATE');
  seen.add(lower);
  if(kind==='sys provision'){
   check(/^[a-z][a-z0-9-]*$/.test(name)&&/^level (?:nominal|none)$/.test(body),'EMPTY_PROVISIONING');
   if(body==='level nominal')active++;
  }else{
   check(kind===row.kind);
   if(key===row.key){
    check(body===bodyFor.get(kind)||(kind===partition&&body===''),'EMPTY_READBACK');
   }else{
    check(lower!==row.key.toLowerCase(),'EMPTY_DUPLICATE');
    check(stock(kind,name)&&body===(kind===partition?'default-route-domain 0':''),'EMPTY_NAMESPACE');
   }
  }
  db.set(key,body);
  i=end+1;
 }
 check(active===2&&db.get('sys provision ltm')==='level nominal'&&
  ['asm','apm'].some(id=>db.get('sys provision '+id)==='level nominal'),'EMPTY_PROVISIONING');
 check(db.has(row.kind+' '+markers.get(row.kind)),'EMPTY_NAMESPACE');
 return db;
}
const listing=db=>Array.from(db,([key,body])=>key+' { '+(body?body+' ':'')+' }\n').join('');
function inverse(op,row,base){
 check(!base.has(row.key),'EMPTY_EXISTS');
 const undo=op.inverse(row,listing(base));
 check(emptyUndo(row,undo),'EMPTY_INVERSE');
 return undo;
}
function recover(op,row,post,undo){
 check(emptyUndo(row,undo),'EMPTY_INVERSE');
 check(post.has(row.key)&&op.readback(row,listing(post)),'EMPTY_READBACK');
 const restored=new Map(post);
 restored.delete(row.key);
 check(inverse(op,row,restored)===undo,'EMPTY_INVERSE');
 return restored;
}
export function emptyQualify(rows,base){
 check(Array.isArray(rows)&&rows.length===1,'EMPTY_SINGLE_OPERATION');
 const row=rows[0],op=operation(row),initial=inventory(row,base);
 const undo=inverse(op,row,initial);
 const post=new Map(initial);
 post.set(row.key,bodyFor.get(row.kind));
 check(same(initial,recover(op,row,inventory(row,listing(post)),undo)),'EMPTY_ROLLBACK');
 return [undo];
}
export function emptyReadback(row,post,undo,base){
 const op=operation(row);
 const restored=recover(op,row,inventory(row,post),undo);
 if(base!==undefined)check(same(inventory(row,base),restored),'EMPTY_DRIFT');
 return true;
}
export function emptyRestored(row,restored,base){
 const op=operation(row),initial=inventory(row,base);
 inverse(op,row,initial);
 check(same(initial,inventory(row,restored)),'EMPTY_DRIFT');
 return true;
}
