// Single-operation model for the scoped controller inventory. It checks
// field equality and deterministic restoration. It cannot attest MCPD, TMM,
// a TLS handshake, log delivery, clock synchronization or URL filtering.
import {isDeepStrictEqual as same} from 'node:util';
import {operations as dns} from '../public/dns-operations.mjs';
import {operations as system} from '../public/system-operations.mjs';
import {operations as platform} from '../public/platform-operations.mjs';
import {operations as shared} from '../public/shared-operations.mjs';

const check=(ok,code='EXTENDED_INVENTORY')=>{if(!ok)throw Error(code)};
const dnsKind='ltm profile dns',ssl='ltm profile client-ssl',url='sys url-db url-category';
const ntp='sys ntp',logging='sys syslog';
const sslFiles=['sys file ssl-cert /Common/default.crt','sys file ssl-cert /Common/ca-bundle.crt',
 'sys file ssl-key /Common/default.key'];
const disabled=new Map([[ntp,'servers none'],[logging,'remote-servers none']]);
const forms=[
 dns.find(op=>op.task==='DNS profile'),
 system.find(op=>op.task==='NTP'),
 system.find(op=>op.task==='Logging'),
 platform.find(op=>op.task==='Chain reference'),
 shared.find(op=>op.task==='Category')
];
const operations=new Map(forms.map(op=>[op.kind,op]));

export function extendedRow(command){
 if(typeof command!=='string'||!/^[a-zA-Z0-9_./:{} -]{1,1024}$/.test(command))return null;
 for(const op of forms){
  const input=op.parse(command);
  if(!input||op.compile(input)!==command)continue;
  const {module,task,kind}=op;
  return {module,task,command,...input,kind,extension:true,
   key:op.singleton?kind:kind+' '+input.object,create:!op.singleton};
 }
 return null;
}

function operation(row){
 const parsed=extendedRow(row?.command);
 check(parsed&&same(parsed,row),'EXTENDED_ROW');
 return operations.get(parsed.kind);
}

export function extendedUndo(row,cmd){
 try{
  const op=operation(row);
  return op.singleton?op.validUndo(row,cmd):cmd==='delete '+row.key;
 }catch{return false}
}

// The guest supplies just the requested namespace, module levels, and
// name-only prerequisite markers. Never ingest key material, arbitrary Tcl,
// descriptions, or a second object disguised as part of a name or field.
function inventory(row,raw){
 check(typeof raw==='string'&&raw.length>0&&raw.length<=16777216&&
  !/[^a-zA-Z0-9_.:/{} \t\r\n-]/.test(raw));
 const text=raw.replaceAll('\r\n','\n');
 const db=new Map(),names=new Set();
 for(let i=0;i<text.length;){
  if(text[i]==='\n'){i++;continue}
  const start=text.indexOf('{',i);
  check(start>i&&start-i<=512);
  const heading=text.slice(i,start);
  check(/^[a-z][a-z0-9-]*(?:[ \t]+[\w./:-]+){1,5}[ \t]+$/.test(heading));
  const key=heading.trimEnd().replace(/[ \t]+/g,' ').replace(/ Common\//,' /Common/');
  const lower=key.toLowerCase();
  check(!names.has(lower),'EXTENDED_DUPLICATE');
  names.add(lower);
  let depth=1;
  for(i=start+1;i<text.length&&depth;i++){
   if(text[i]==='{')depth++;
   else if(text[i]==='}')depth--;
  }
  check(depth===0&&(i===text.length||text[i]==='\n'));
  const body=text.slice(start+1,i-1).trim().replace(/[ \t\n]+/g,' ').replace(/(^| )Common\//g,'$1/Common/');
  if(/^sys provision [a-z][a-z0-9-]*$/.test(key)){
   check(/^level (nominal|none|minimum|dedicated)$/.test(body));
  }else if(row.kind===ssl&&sslFiles.includes(key)){
   check(body==='');
  }else if(row.create){
   check(key.startsWith(row.kind+' ')&&/^\/[\w.-]+(?:\/[\w.-]+)+$/.test(key.slice(row.kind.length+1)));
   if(key!==row.key){
    check(lower!==row.key.toLowerCase(),'EXTENDED_DUPLICATE');
    check(!body||key===dnsKind+' /Common/dns'&&body==='defaults-from none');
   }
  }else check(key===row.key);
  db.set(key,body);
 }
 const active=[...db].filter(([key,value])=>key.startsWith('sys provision ')&&value!=='level none');
 check(active.length===2&&db.get('sys provision ltm')==='level nominal'&&
  ['asm','apm'].some(module=>db.get('sys provision '+module)==='level nominal'),'EXTENDED_PROVISIONING');
 if(row.kind===dnsKind)check(db.has(dnsKind+' /Common/dns'),'EXTENDED_PARENT');
 if(row.kind===ssl){
  check(db.has(ssl+' /Common/clientssl')&&sslFiles.every(key=>db.has(key)),'EXTENDED_CERTIFICATE');
 }
 if(row.kind===url){
  check(['asm','apm'].some(m=>db.get('sys provision '+m)==='level nominal'),'EXTENDED_PROVISIONING');
  check([...db.keys()].some(k=>k!==row.key&&k.startsWith(url+' /Common/')),'EXTENDED_NAMESPACE');
 }
 return db;
}

const listing=db=>Array.from(db,([key,body])=>key+' { '+(body?body+' ':'')+' }\n').join('');
function postImage(row){
 switch(row.kind){
  case ntp:return 'servers { '+row.value+' }';
  case logging:return 'remote-servers { qa_studio { host '+row.value+' remote-port 514 } }';
  case url:return 'display-name '+row.value;
  case dnsKind:return 'defaults-from /Common/dns';
  case ssl:return 'defaults-from /Common/clientssl cert /Common/default.crt key /Common/default.key chain /Common/ca-bundle.crt';
  default:throw Error('EXTENDED_ROW');
 }
}

function derive(row,op,db){
 if(row.create)check(!db.has(row.key),'EXTENDED_EXISTS');
 else check(db.get(row.key)===disabled.get(row.kind),'EXTENDED_PREIMAGE');
 let undo;
 try{undo=op.inverse(row,listing(db))}catch{throw Error('EXTENDED_PREIMAGE')}
 check(extendedUndo(row,undo),'EXTENDED_INVERSE');
 return undo;
}

// Interpret only the inverse grammar of this cohort. Reconstruct the
// original state from the post-image, independently of the input baseline.
function recover(row,op,post,undo){
 check(extendedUndo(row,undo),'EXTENDED_INVERSE');
 const restored=new Map(post);
 if(row.create)check(restored.delete(row.key),'EXTENDED_READBACK');
 else if(undo==='modify sys ntp servers none')restored.set(ntp,'servers none');
 else if(undo==='modify sys syslog remote-servers delete { qa_studio }'){
  restored.set(logging,'remote-servers none');
 }else throw Error('EXTENDED_INVERSE');
 check(derive(row,op,restored)===undo,'EXTENDED_INVERSE');
 check(op.readback(row,listing(post),listing(restored))===true,'EXTENDED_READBACK');
 return restored;
}

export function extendedQualify(rows,base){
 check(Array.isArray(rows)&&rows.length===1,'EXTENDED_SINGLE_OPERATION');
 const [row]=rows,op=operation(row);
 const initial=inventory(row,base);
 const undo=derive(row,op,initial);
 const post=new Map(initial);
 post.set(row.key,postImage(row));
 const result=recover(row,op,inventory(row,listing(post)),undo);
 check(same(initial,result),'EXTENDED_ROLLBACK');
 return [undo];
}

export function extendedReadback(row,text,undoCommand){
 const op=operation(row);
 recover(row,op,inventory(row,text),undoCommand);
 return true;
}
