// Detached profile candidates only. A scoped field comparison cannot prove
// log delivery, analytics collection, attachment or live appliance rollback.
import {isDeepStrictEqual as same} from 'node:util';
import {operations} from '../public/ltm-operations.mjs';

const analytics='ltm profile analytics',logging='security log profile';
const forms=operations.filter(op=>op.kind===analytics||op.kind===logging);
const modules=['afm','asm','avr','gtm','ltm'];
const check=(ok,code='PROFILES_INVENTORY')=>{if(!ok)throw Error(code)};
const markers={
 [analytics]:['/Common/analytics'],
 [logging]:['/Common/Log all requests','/Common/Log illegal requests','/Common/global-network',
  '/Common/internal-remote-logger-cloud-security-services','/Common/local-bot-defense','/Common/local-dos']
};

export function profilesRow(command){
 if(typeof command!=='string'||!/^[A-Za-z0-9_./ -]{1,256}$/.test(command))return null;
 for(const op of forms){
  const input=op.parse(command);
  if(!input||op.compile(input)!==command)continue;
  const {module,task,kind}=op;
  if(markers[kind].some(m=>input.object.toLowerCase()===m.toLowerCase())||/\/(?:recursive|glob|regex)$/i.test(input.object))return null;
  return {module,task,kind,command,...input,key:kind+' '+input.object,create:true,extension:true,family:'profiles'};
 }
 return null;
}
function operation(row){
 const parsed=profilesRow(row?.command);
 check(parsed&&same(parsed,row),'PROFILES_ROW');
 return forms.find(op=>op.kind===parsed.kind);
}
export function profilesUndo(row,command){
 try{
  operation(row);
  return command==='delete '+row.key;
 }catch{return false}
}
function postImage(row){
 return row.kind===analytics?'defaults-from /Common/analytics':'description '+row.value;
}

// The guest returns provisioning and a single profile family. Only stock
// name markers and the target field cross this boundary. Full snapshots
// and unchanged-object hashes are checked separately by the controller.
function inventory(row,raw){
 check(typeof raw==='string'&&raw.length>0&&raw.length<=16777216);
 const text=raw.replaceAll('\r\n','\n');
 check(!/[^A-Za-z0-9_."\/{} \t\n-]/.test(text));
 const db=new Map(),seen=new Set();
 let active=0;
 for(let i=0;i<text.length;){
  if(text[i]==='\n'){i++;continue}
  const open=text.indexOf('{',i);
  check(open>i&&open-i<=256);
  const heading=/^(sys provision|ltm profile analytics|security log profile)[ \t]+(.+?)[ \t]+$/.exec(text.slice(i,open));
  check(heading);
  const [,kind,token]=heading,end=text.indexOf('}',open+1);
  check(end>open&&end-open<=256&&(end+1===text.length||text[end+1]==='\n'));
  const body=text.slice(open+1,end).trim().replace(/[ \t\n]+/g,' ').replace(/^defaults-from Common\//,'defaults-from /Common/');
  let name=token;
  if(kind==='sys provision'){
   check(/^[a-z][a-z0-9-]*$/.test(name)&&/^level (?:none|nominal)$/.test(body),'PROFILES_PROVISIONING');
   if(body==='level nominal')active++;
  }else{
   check(kind===row.kind);
   if(kind===logging&&/^"\/?Common\/[\w.-]+(?: [\w.-]+)+"$/.test(name))name=name.slice(1,-1);
   else check(/^\/?Common\/[\w.-]+$/.test(name));
   name=name.replace(/^Common\//,'/Common/');
   if(name===row.object)check(body===postImage(row),'PROFILES_READBACK');
   else{
    check(name.toLowerCase()!==row.object.toLowerCase(),'PROFILES_DUPLICATE');
    check(markers[kind].includes(name)&&body===(kind===analytics?'defaults-from none':''),'PROFILES_NAMESPACE');
   }
  }
  const key=kind+' '+name;
  check(!seen.has(key.toLowerCase()),'PROFILES_DUPLICATE');
  seen.add(key.toLowerCase());
  db.set(key,body);
  i=end+1;
 }
 check(active===modules.length&&modules.every(id=>db.get('sys provision '+id)==='level nominal'),'PROFILES_PROVISIONING');
 check(markers[row.kind].every(name=>db.has(row.kind+' '+name)),'PROFILES_NAMESPACE');
 return db;
}
function listing(db){
 return Array.from(db,([key,body])=>{
  const name=key.slice(logging.length+1);
  if(key.startsWith(logging+' ')&&name.includes(' '))key=logging+' "'+name+'"';
  return key+' { '+(body?body+' ':'')+' }\n';
 }).join('');
}
function inverse(op,row,base){
 check(!base.has(row.key),'PROFILES_EXISTS');
 const undo=op.inverse(row,listing(base));
 check(profilesUndo(row,undo),'PROFILES_INVERSE');
 return undo;
}
function recover(op,row,post,undo){
 check(profilesUndo(row,undo),'PROFILES_INVERSE');
 check(post.has(row.key)&&op.readback(row,listing(post)),'PROFILES_READBACK');
 const restored=new Map(post);
 restored.delete(row.key);
 check(inverse(op,row,restored)===undo,'PROFILES_INVERSE');
 return restored;
}
export function profilesQualify(rows,base){
 check(Array.isArray(rows)&&rows.length===1,'PROFILES_SINGLE_OPERATION');
 const row=rows[0],op=operation(row),initial=inventory(row,base);
 const undo=inverse(op,row,initial);
 const post=new Map(initial);
 post.set(row.key,postImage(row));
 check(same(initial,recover(op,row,inventory(row,listing(post)),undo)),'PROFILES_ROLLBACK');
 return [undo];
}
export function profilesReadback(row,post,undo,base){
 const op=operation(row),restored=recover(op,row,inventory(row,post),undo);
 if(base!==undefined)check(same(inventory(row,base),restored),'PROFILES_DRIFT');
 return true;
}
