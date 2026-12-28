// RC.91 accepted both category controls in discarded transactions. The
// category has no URLs or consumer. Neither classification nor a committed
// recovery follows from that observation.
import {operations as firewall} from './afm-operations.mjs';

const check=(ok,message)=>{if(!ok)throw Error(message)};
const kind='sys url-db url-category';
const label=value=>typeof value==='string'&&/^[A-Za-z][A-Za-z0-9_-]{0,62}$/.test(value)&&
 !/^(all|default|none|recursive|glob|regex)$/i.test(value);
function checkTask(row,module,task){
 check(row&&(row.module===undefined||row.module===module)&&(row.task===undefined||row.task===task),
  'Choose the matching shared security task.');
}
function compile(row){
 checkTask(row,'urldb','Category');
 check(typeof row.object==='string'&&row.object.startsWith('/Common/')&&label(row.object.slice(8)),
  'Choose a new /Common/ category beginning with a letter, up to 63 letters, digits, underscores or hyphens.');
 check(label(row.value),'Use a one-word display name beginning with a letter.');
 return 'create '+kind+' '+row.object+' display-name '+row.value;
}

// Scope to full, top-level declarations. A quoted string, a reference or a
// partial object cannot establish that a category exists or can be removed.
function inspect(raw,row){
 const bad='Read a complete, unambiguous URL category inventory on the target.';
 check(row.command===undefined||row.command===compile(row),'Recheck the URL category proposal.');
 check(typeof raw==='string'&&raw.length<=16777216&&!/[\0\\]/.test(raw),bad);
 const text=raw.replaceAll('\r\n','\n');
 const levels=new Map(),names=new Set();
 let match;
 for(let i=0;i<text.length;){
  while(i<text.length&&/[ \t\n]/.test(text[i]))i++;
  if(i===text.length)break;
  const start=text.indexOf('{',i);
  check(start>i,bad);
  const heading=text.slice(i,start);
  check(/^[a-z][\w-]*(?:[ \t]+[\w.:/%-]+){1,6}[ \t]+$/.test(heading),bad);
  const head=heading.trimEnd().replace(/[ \t]+/g,' ');
  let depth=1,quoted=false;
  for(i=start+1;i<text.length&&depth;i++){
   if(text[i]==='"')quoted=!quoted;
   else if(!quoted&&text[i]==='{')depth++;
   else if(!quoted&&text[i]==='}')depth--;
  }
  check(!quoted&&!depth&&(i===text.length||text[i]==='\n'),bad);
  const body=text.slice(start+1,i-1).trim().replace(/[ \t\n]+/g,' ');
  if(head==='sys provision'||head.startsWith('sys provision ')){
   const name=head.slice(14).replace(/^\/?Common\//,'');
   check(/^[a-z][\w-]*$/.test(name)&&!levels.has(name),bad);
   levels.set(name,body);
  }else if(head===kind||head.startsWith(kind+' ')){
   const name=head.slice(kind.length+1).replace(/^Common\//,'/Common/');
   const lower=name.toLowerCase();
   check(/^\/[\w.-]+\/[\w.-]+$/.test(name)&&!names.has(lower),bad);
   names.add(lower);
   if(lower===row.object.toLowerCase()){
    check(name===row.object,bad);
    match=body;
   }
  }
 }
 const nominal=name=>levels.get(name)==='level nominal';
 check(nominal('ltm')&&['apm','asm','urldb'].some(nominal),
  'Confirm the URL category namespace with nominal LTM and APM, ASM or URLDB.');
 return match;
}

const category=Object.freeze({
 module:'urldb',task:'Category',kind,requires:Object.freeze(['ltm']),
 objectLabel:'New empty URL category',valueLabel:'Display name (one word)',
 object:'/Common/qa_category',value:'qa',compile,
 parse(command){
  if(typeof command!=='string'||command.length>1024)return null;
  const parts=command.split(' ');
  const row={object:parts[4],value:parts[6]};
  try{return compile(row)===command?row:null}catch{return null}
 },
 inverse(row,base,prior=[]){
  compile(row);
  check(Array.isArray(prior)&&prior.length<=32&&!prior.some(p=>p.task==='Category'&&
    p.object.toLowerCase()===row.object.toLowerCase()),'Create each URL category only once.');
  check(inspect(base,row)===undefined,'Choose a new URL category. Existing categories cannot be overwritten.');
  return 'delete '+kind+' '+row.object;
 },
 readback(row,post){
  try{
   compile(row);
   return inspect(post,row)==='display-name '+row.value;
  }catch{return false}
 }
});

// The two wizard labels share one command and one inverse. Reuse the AFM
// checks including nominal DoS provisioning. The ASM+LTM combined control
// was rejected with 01070295:3. Never turn this into a mitigation claim.
const profile=firewall.find(op=>op.kind==='security dos profile');
function asProfile(row){
 checkTask(row,'security','DoS protection');
 return {...row,module:profile.module,task:profile.task};
}
const dos=Object.freeze({
 ...profile,module:'security',task:'DoS protection',
 objectLabel:'New detached DoS profile (no traffic protection)',
 compile:row=>profile.compile(asProfile(row)),
 inverse(row,base,prior=[]){
  check(Array.isArray(prior)&&prior.length<=32,'Check the earlier changes in this plan.');
  return profile.inverse(asProfile(row),base,prior.map(p=>p.task==='DoS protection'?asProfile(p):p));
 },
 readback(row,post){
  try{return profile.readback(asProfile(row),post)}catch{return false}
 }
});

export const operations=Object.freeze([category,dos]);
