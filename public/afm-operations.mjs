// Detached creates only. RC.91's paired ACL controls did not establish
// deployment support on either non-AFM profile. The controller still needs
// current namespace, transaction, replay and rollback checks for each target.
const check=(ok,message)=>{if(!ok)throw Error(message)};
const label=s=>typeof s==='string'&&/^[A-Za-z][A-Za-z0-9_-]{0,62}$/.test(s)&&!/^(all|none|default)$/i.test(s);
const path=s=>typeof s==='string'&&s.startsWith('/Common/')&&label(s.slice(8));
function host(s){
 if(typeof s!=='string'||s.length>15)return false;
 const parts=s.split('.');
 if(parts.length!==4||parts.some(v=>!/^(?:0|[1-9]\d{0,2})$/.test(v)||+v>255))return false;
 const [a,b]=parts.map(Number);
 return a>0&&a<224&&a!==127&&!(a===169&&b===254);
}
const addresses='security firewall address-list';
const rules='security firewall rule-list';
const policy='security firewall policy';
const dos='security dos profile';
const kinds=[addresses,rules,policy,dos];

// Read the scoped recursive listing, never a substring of a sibling or a
// nested object. The scoped listing may include other families. Ignore their
// quoted text while counting braces. Never guess at a malformed header.
function inventory(raw,required){
 const bad='The scoped AFM inventory is missing, incomplete or ambiguous.';
 check(typeof raw==='string'&&raw.length>0&&raw.length<=16777216&&!/[\0\\]/.test(raw),bad);
 const text=raw.replaceAll('\r\n','\n');
 const entries=new Map();
 const keys=new Set();
 let level;
 for(let i=0;i<text.length;){
  while(i<text.length&&/[ \t\n]/.test(text[i]))i++;
  if(i===text.length)break;
  const open=text.indexOf('{',i);
  check(open>i,bad);
  const head=text.slice(i,open);
  check(/^[a-z][\w-]*(?:[ \t]+[\w.:/%-]+){1,5}[ \t]+$/.test(head),bad);
  const header=head.trimEnd().replace(/[ \t]+/g,' ');
  i=open+1;
  let depth=1,quoted=false;
  for(;i<text.length&&depth;i++){
   if(text[i]==='"')quoted=!quoted;
   else if(!quoted&&text[i]==='{')depth++;
   else if(!quoted&&text[i]==='}')depth--;
  }
  check(!depth&&!quoted&&(i===text.length||text[i]==='\n'),bad);
  const body=text.slice(open+1,i-1).trim().replace(/[ \t\n]+/g,' ');
  if(header.startsWith('sys provision ')){
   const name=header.slice(14).replace(/^\/?Common\//,'');
   check(/^[a-z][a-z0-9-]*$/.test(name),bad);
   if(name===required){
    check(level===undefined,bad);
    level=body;
   }
   continue;
  }
  const kind=kinds.find(k=>header===k||header.startsWith(k+' '));
  if(!kind)continue;
  const object=header.slice(kind.length+1).replace(/^Common\//,'/Common/');
  check(/^\/[\w.-]+\/[\w.-]+$/.test(object),bad);
  const key=kind+' '+object;
  check(!keys.has(key.toLowerCase()),bad);
  keys.add(key.toLowerCase());
  entries.set(key,body.replace(/(^| )Common\//g,'$1/Common/'));
 }
 check(level==='level nominal','Confirm nominal '+required.toUpperCase()+' provisioning before checking this change.');
 return {entries,keys};
}

function operation(task,kind,objectLabel,valueLabel,object,value,valid,edit,listed,parent){
 const requires=Object.freeze([kind===dos?'dos':'afm']);
 const [left,right]=edit.split('@');
 const [before,after]=listed.split('@');
 const prefix='create '+kind+' ';
 function compile(row){
  check(row&&(row.module===undefined||row.module==='afm')&&(row.task===undefined||row.task===task),
   'Choose the matching AFM task.');
  check(path(row.object),'Choose a new /Common/ name beginning with a letter, up to 63 letters, digits, hyphens or underscores.');
  check(valid(row.value),valid===host?'Enter one unicast IPv4 host address.':
   valid===label?'Enter one description word beginning with a letter, up to 63 letters, digits, hyphens or underscores.':
   'Enter the /Common/ path of the '+parent.task.toLowerCase()+' created earlier in this plan.');
  return prefix+row.object+' '+left+row.value+right;
 }
 function parse(command){
  if(typeof command!=='string'||command.length>1024||!command.startsWith(prefix))return null;
  const end=command.indexOf(' ',prefix.length);
  if(end<0)return null;
  const row={object:command.slice(prefix.length,end),value:command.slice(end+1+left.length,command.length-right.length)};
  try{return compile(row)===command?row:null}catch{return null}
 }
 function absent(row,base,prior){
  const command=compile(row);
  check(row.command===undefined||row.command===command,'AFM_COMMAND');
  check(!base.keys.has((kind+' '+row.object).toLowerCase())&&
   !prior.some(r=>r.task===task&&r.object.toLowerCase()===row.object.toLowerCase()),'AFM_EXISTS');
  if(parent){
   const index=prior.findIndex(r=>r.task===parent.task&&r.object===row.value);
   check(index>=0&&prior.filter(r=>r.task===parent.task&&r.object===row.value).length===1,'AFM_DEPENDENCY');
   parent.absent(prior[index],base,prior.slice(0,index));
  }
 }
 function matches(name,entries,expected){
  const body=entries.get(kind+' '+name);
  if(!body||!body.startsWith(before)||!body.endsWith(after))return false;
  const found=body.slice(before.length,body.length-after.length);
  if(!valid(found)||body!==before+found+after||(expected!==undefined&&expected!==found))return false;
  return !parent||parent.matches(found,entries);
 }
 const spec=Object.freeze({module:'afm',task,objectLabel,valueLabel,object,value,kind,requires,compile,parse,
  inverse(row,base,priorRows=[]){
   check(Array.isArray(priorRows)&&priorRows.length<=32,'AFM_DEPENDENCY');
   absent(row,inventory(base,requires[0]),priorRows);
   return 'delete '+kind+' '+row.object;
  },
  readback(row,base){
   try{
    const command=compile(row);
    return (row.command===undefined||row.command===command)&&matches(row.object,inventory(base,requires[0]).entries,row.value);
   }catch{return false}
  }
 });
 return {task,spec,absent,matches};
}

// The three linked examples match the exact RC.91 policy-forward commands.
// A detached policy does not attach to a listener, route domain or global rule.
const address=operation('Address list',addresses,'New address list','Source IPv4 host',
 '/Common/qa_addr','192.0.2.17',host,'addresses add { @ }','addresses { @ }');
const list=operation('Rule list',rules,'New TCP allow rule list','Address list created earlier in this plan',
 '/Common/qa_rules',address.spec.object,path,
 'rules add { qa_allow { place-after last action accept ip-protocol tcp source { address-lists add { @ } } } }',
 'rules { qa_allow { action accept ip-protocol tcp source { address-lists { @ } } } }',address);
const firewall=operation('Firewall policy',policy,'New detached firewall policy','Rule list created earlier in this plan',
 '/Common/qa_guard',list.spec.object,path,
 'rules add { qa_filter { place-after last rule-list @ } }','rules { qa_filter { rule-list @ } }',list);
// RC.46 recovered this description-only declaration. The RC.91 ASM+LTM
// control rejected create with delete (01070295:3). Require nominal DoS and
// fresh validation. This form configures no mitigation or enforcement.
const profile=operation('DoS profile',dos,'New detached DoS profile','Description (one word)',
 '/Common/qa_dos','qa',label,'description @','description @');

export const operations=Object.freeze([address.spec,list.spec,firewall.spec,profile.spec]);
