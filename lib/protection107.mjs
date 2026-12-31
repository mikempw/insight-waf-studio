// Fixed detached objects. The model can compare earlier discarded survey
// profiles, but the deployed worker is restricted to the paired 1.07
// provisioning. No session, listener, URL decision or mitigation is implied.
import {isDeepStrictEqual as same} from 'node:util';
import {operations} from '../public/access-operations.mjs';

const filter=operations.find(op=>op.kind==='apm url-filter');
const controls=[
 {module:'swg',task:'URL filter',kind:'apm url-filter',object:'/Common/qa_filter',
  field:'description',value:'qa',measured:'apm,ltm'},
 {module:'security',task:'Bot defense',kind:'security bot-defense profile',object:'/Common/qa_bot',
  field:'api-access-strict-mitigation',value:'disabled',measured:'asm,ltm'}
];
const combined=['apm,asm,ltm,swg','apm,asm,ltm'];
const check=(ok,code='PROTECTION_INVENTORY')=>{if(!ok)throw Error(code)};
const fields=op=>op.field+' '+op.value;
const key=op=>op.kind+' '+op.object;
export function protectionRow(command){
 const op=controls.find(op=>command==='create '+key(op)+' '+fields(op));
 if(!op)return null;
 const {module,task,kind,object,value}=op;
 if(kind===filter.kind)check(filter.compile(op)===command,'PROTECTION_CONTROL');
 return {module,task,kind,object,value,command,key:key(op),create:true,extension:true,family:'protection'};
}
function operation(row){
 const parsed=protectionRow(row?.command);
 check(parsed&&same(parsed,row),'PROTECTION_ROW');
 return controls.find(op=>op.kind===parsed.kind);
}
export function protectionUndo(row,command){
 try{return command==='delete '+key(operation(row))}catch{return false}
}

// A successful namespace read has a completion marker even for zero
// objects. The guest hashes unrelated entries and emits no descriptions.
function inventory(op,raw){
 check(typeof raw==='string'&&raw.length>0&&raw.length<=65536);
 const text=raw.replaceAll('\r\n','\n');
 const parts=text.split('\n# studio-protection ');
 check(parts.length===2&&parts[1].startsWith(key(op)+' '),'PROTECTION_NAMESPACE');
 const end=parts[1].slice(key(op).length+1);
 const match=/^(ABSENT|PRESENT) ([a-f0-9]{64}) COMPLETE\n$/.exec(end);
 check(match,'PROTECTION_NAMESPACE');
 const present=match[1]==='PRESENT',peers=match[2];
 const body=parts[0];
 check(!/[^a-zA-Z0-9_.\/{} \t\n-]/.test(body));
 const tokens=body.trim().split(/\s+/);
 const levels=new Map(),active=[];
 let i=0;
 while(tokens[i]==='sys'){
  const [,provision,id,open,field,level,close]=tokens.slice(i,i+7);
  check(provision==='provision'&&open==='{'&&field==='level'&&close==='}'&&
   /^[a-z][a-z0-9-]{0,63}$/.test(id)&&!levels.has(id)&&['nominal','none'].includes(level),'PROTECTION_PROVISIONING');
  levels.set(id,level);
  if(level==='nominal')active.push(id);
  i+=7;
 }
 const modules=active.sort().join(',');
 check(modules===op.measured||combined.includes(modules),'PROTECTION_PROVISIONING');
 const target=tokens.slice(i).join(' ').replace(' Common/',' /Common/');
 check(target===(present?key(op)+' { '+fields(op)+' }':''),'PROTECTION_READBACK');
 return {levels,modules,present,peers};
}
function render(op,state){
 const rows=Array.from(state.levels,([id,level])=>'sys provision '+id+' { level '+level+' }');
 if(state.present)rows.push(key(op)+' { '+fields(op)+' }');
 rows.push('# studio-protection '+key(op)+' '+(state.present?'PRESENT':'ABSENT')+' '+state.peers+' COMPLETE');
 return rows.join('\n')+'\n';
}
export function protectionScope(row,raw){
 const op=operation(row),{modules}=inventory(op,raw);
 return {modules,source:modules===op.measured?'stage-106':'combined-candidate'};
}
// The caller separately requires pinned platform receipts, transaction
// validation, service checks and restoration. Never infer scope from a row.
export function requireProtectionInventory(row,raw){
 check(arguments.length===2&&inventory(operation(row),raw).modules==='apm,asm,ltm','PROTECTION_PROVISIONING');
 return true;
}
function inverse(op,state){
 check(!state.present,'PROTECTION_EXISTS');
 // The public URL-filter form is deliberately stricter than this lab
 // model. Reuse its inverse only on its own four-module inventory.
 if(op.kind===filter.kind&&state.modules===filter.requires.join(','))
  return filter.inverse(op,render(op,state).split('#')[0]);
 return 'delete '+key(op);
}
function recover(op,row,state,undo){
 check(protectionUndo(row,undo),'PROTECTION_INVERSE');
 check(state.present,'PROTECTION_READBACK');
 if(op.kind===filter.kind&&state.modules===filter.requires.join(','))
  check(filter.readback(op,render(op,state).split('#')[0]),'PROTECTION_READBACK');
 const restored=inventory(op,render(op,{...state,present:false}));
 check(inverse(op,restored)===undo,'PROTECTION_INVERSE');
 return restored;
}
export function protectionQualify(rows,base){
 check(Array.isArray(rows)&&rows.length===1,'PROTECTION_SINGLE_OPERATION');
 const [row]=rows,op=operation(row),initial=inventory(op,base);
 const undo=inverse(op,initial);
 const projected=inventory(op,render(op,{...initial,present:true}));
 check(same(initial,recover(op,row,projected,undo)),'PROTECTION_ROLLBACK');
 return [undo];
}
export function protectionReadback(row,post,undo,base){
 const op=operation(row),restored=recover(op,row,inventory(op,post),undo);
 // The three-argument controller path separately checks the full snapshot
 // and untouched-object digest. Supply the baseline for a local comparison.
 if(base!==undefined)check(same(inventory(op,base),restored),'PROTECTION_DRIFT');
 return true;
}
