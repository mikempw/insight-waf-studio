// Offline field model only. No execution or qualification gate is installed
// here. A controller must compare the entire reviewed inventory and running
// snapshot again before use. Its untouched digest must retain every sibling
// property. An exact rollback also requires the original recursive listing.
import {isDeepStrictEqual as same} from 'node:util';
import {operations} from '../public/system-operations.mjs';

const dns='sys dns';
const schedule='sys url-db download-schedule urldb';
const telemetry='analytics global-settings';
const names=new Map([
 [dns,['name-servers']],
 [schedule,['status']],
 [telemetry,['offbox-protocol','offbox-tcp-addresses','offbox-tcp-port']]
]);
const forms=operations.filter(op=>names.has(op.kind));
const check=(ok,reason='SETTINGS_INVENTORY')=>{if(!ok)throw Error(reason)};

export function settingsRow(command){
 if(typeof command!=='string'||!/^[a-z0-9.{} -]{1,512}$/.test(command))return null;
 for(const op of forms){
  const input=op.parse(command);
  if(!input||op.compile(input)!==command)continue;
  // The paired transaction exercised disabling an enabled schedule. An
  // inverse alone cannot qualify a new forward operation.
  if(op.kind===schedule&&input.value!=='false')return null;
  const {module,task,kind}=op;
  return {module,task,command,...input,kind,extension:true,key:kind,create:false};
 }
 return null;
}
function operation(row){
 const parsed=settingsRow(row?.command);
 check(parsed&&same(row,parsed),'SETTINGS_ROW');
 return forms.find(op=>op.kind===parsed.kind);
}

// Expected projection in this exact order:
// list sys provision level
// # studio-recursive <kind> EMPTY|NONEMPTY
// <kind> { <explicit effective fields> }
// The marker is supplied by a separate look at the recursive inventory.
// First-use analytics left a residual stanza despite effective defaults.
function inventory(kind,raw){
 check(typeof raw==='string'&&raw.length>0&&raw.length<=65536);
 const text=raw.replaceAll('\r\n','\n');
 check(!/[^a-zA-Z0-9.#{} \t\n-]/.test(text));
 const parts=text.split('\n# studio-recursive ');
 check(parts.length===2);
 const end=parts[1].indexOf('\n');
 check(end>0);
 const marker=parts[1].slice(0,end);
 const present=marker===kind+' NONEMPTY';
 check(present||marker===kind+' EMPTY','SETTINGS_PRESENCE');
 const words=parts[0].trim().split(/\s+/);
 const modules=new Map();
 for(let i=0;i<words.length;i+=7){
  const [sys,provision,name,open,field,level,close]=words.slice(i,i+7);
  check(sys==='sys'&&provision==='provision'&&open==='{'&&field==='level'&&close==='}'&&
   /^[a-z][a-z0-9-]*$/.test(name)&&!modules.has(name)&&['nominal','minimum','dedicated','none'].includes(level));
  modules.set(name,level);
 }
 const active=[...modules].filter(([,level])=>level!=='none');
 check(active.length===2&&modules.get('ltm')==='nominal'&&['asm','apm'].some(m=>modules.get(m)==='nominal'),
  'SETTINGS_PROVISIONING');
 const scoped=parts[1].slice(end+1).trim().replace(/\s+/g,' ');
 const prefix=kind+' { ';
 check(scoped.startsWith(prefix)&&scoped.endsWith(' }'));
 const tokens=scoped.slice(prefix.length,-2).split(' ');
 const fields=new Map(),allowed=names.get(kind);
 for(let i=0;i<tokens.length;){
  const key=tokens[i++];
  check(allowed.includes(key)&&!fields.has(key)&&i<tokens.length);
  const value=tokens[i++];
  if(value==='{'){
   const host=tokens[i++];
   check(/^[0-9.]{7,15}$/.test(host)&&tokens[i++]==='}');
   fields.set(key,'{ '+host+' }');
  }else{
   check(/^[a-z0-9]+$/.test(value));
   fields.set(key,value);
  }
 }
 check(fields.size===allowed.length);
 return {present,fields};
}

function stanza(kind,fields){
 return kind+' { '+[...fields].map(([k,v])=>k+' '+v).join(' ')+' }\n';
}
function output(row){
 if(row.kind===dns)return new Map([['name-servers','{ '+row.value+' }']]);
 if(row.kind===schedule)return new Map([['status','false']]);
 return new Map([['offbox-protocol','tcp'],['offbox-tcp-addresses','{ '+row.value+' }'],['offbox-tcp-port','514']]);
}

// Decode the inverse independently. Keep none distinct from a single
// resolver. No free-form appliance value becomes an inverse command.
function reverse(row,op,command){
 check(op.validUndo(row,command),'SETTINGS_INVERSE');
 if(row.kind===dns){
  if(command==='modify sys dns name-servers none')return new Map([['name-servers','none']]);
  const old=op.parse(command);
  check(old&&op.compile(old)===command&&old.value!==row.value,'SETTINGS_INVERSE');
  return new Map([['name-servers','{ '+old.value+' }']]);
 }
 if(row.kind===schedule){
  check(command==='modify sys url-db download-schedule urldb status true','SETTINGS_INVERSE');
  return new Map([['status','true']]);
 }
 check(command==='modify analytics global-settings offbox-protocol none offbox-tcp-addresses none offbox-tcp-port 0','SETTINGS_INVERSE');
 return new Map([['offbox-protocol','none'],['offbox-tcp-addresses','none'],['offbox-tcp-port','0']]);
}
function derive(row,op,{present,fields}){
 if(row.kind===dns&&fields.get('name-servers')!=='none')check(present,'SETTINGS_PRESENCE');
 let undo;
 try{undo=op.inverse(row,stanza(row.kind,fields))}catch{throw Error('SETTINGS_PREIMAGE')}
 check(same(reverse(row,op,undo),fields),'SETTINGS_ROLLBACK');
 return undo;
}

export function settingsUndo(row,command,before){
 try{
  const op=operation(row);
  // Two arguments constrain grammar only. Never dispatch on that check.
  if(arguments.length===2)return op.validUndo(row,command);
  return derive(row,op,inventory(row.kind,before))===command;
 }catch{return false}
}

function readback(row,op,post,undo){
 const restored=reverse(row,op,undo);
 check(post.present&&same(post.fields,output(row)),'SETTINGS_READBACK');
 const prior=stanza(row.kind,restored);
 check(op.inverse(row,prior)===undo&&op.readback(row,stanza(row.kind,post.fields),prior),'SETTINGS_READBACK');
 return restored;
}

export function settingsQualify(rows,base){
 check(Array.isArray(rows)&&rows.length===1,'SETTINGS_SINGLE_OPERATION');
 const [row]=rows,op=operation(row);
 const before=inventory(row.kind,base);
 const undo=derive(row,op,before);
 const restored=readback(row,op,{present:true,fields:output(row)},undo);
 check(same(before.fields,restored),'SETTINGS_ROLLBACK');
 return [undo];
}

// Post-state alone cannot identify the old resolver. The caller must bind
// this exact inverse to the reviewed preimage before checking the post-state.
export function settingsReadback(row,text,undoCommand){
 const op=operation(row);
 readback(row,op,inventory(row.kind,text),undoCommand);
 return true;
}
