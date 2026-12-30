// Detached creations only. These forms cannot grant a session, attach a
// policy, select a subscriber, bind a listener or supply a credential.
const lsn='ltm lsn-pool',filter='apm url-filter',pem='pem policy',fps='security anti-fraud profile';
const check=(ok,message)=>{if(!ok)throw Error(message)};
const name=s=>typeof s==='string'&&/^[A-Za-z][A-Za-z0-9_-]{0,62}$/.test(s)&&!/^(all|none|default)$/i.test(s);
const identifier=s=>name(s)&&!/^(recursive|glob|regex)$/i.test(s);
const path=s=>typeof s==='string'&&s.startsWith('/Common/')&&identifier(s.slice(8));
const normalize=s=>s.replace(/^Common\//,'/Common/');
function subnet(s){
 if(typeof s!=='string'||s.length>18||!s.endsWith('/28'))return false;
 const parts=s.slice(0,-3).split('.');
 if(parts.length!==4||!parts.every(p=>/^(0|[1-9][0-9]{0,2})$/.test(p)&&+p<256))return false;
 const [a,b,,d]=parts.map(Number);
 return a>0&&a<224&&a!==127&&!(a===169&&b===254)&&d%16===0;
}

// Parse only top-level scoped tmsh objects. Do not infer absence from a
// malformed response or treat a nested entry as a prerequisite.
function inventory(raw,kinds,requires){
 const bad='Check the complete target inventory for this task.';
 check(typeof raw==='string'&&raw.length>0&&raw.length<=16777216&&!/[\0\\]/.test(raw),bad);
 const objects=new Map(),levels=new Map(),keys=new Set();
 let depth=0,header=[],body=[];
 for(const [token] of raw.matchAll(/"[^"]*"|[{}"]|[^{}"\s]+/g)){
  check(token!=='"',bad);
  if(token==='{'&&depth++===0)continue;
  if(token==='}'){
   check(depth>0,bad);
   if(--depth===0){
    check(header.length>=2&&header.length<=7,bad);
    const full=header.join(' ');
    if(full.startsWith('sys provision ')){
     const module=header[2].replace(/^\/?Common\//,'');
     check(header.length===3&&/^[a-z][a-z0-9-]*$/.test(module)&&!levels.has(module),bad);
     levels.set(module,body.join(' '));
    }else{
     for(const kind of kinds){
      if(full!==kind&&!full.startsWith(kind+' '))continue;
      const object=normalize(full.slice(kind.length+1));
      check(/^\/[\w.-]+\/[\w.-]+$/.test(object),bad);
      const key=kind+' '+object;
      check(!keys.has(key.toLowerCase()),bad);
      keys.add(key.toLowerCase());
      objects.set(key,body.map(normalize).join(' '));
     }
    }
    header=[];
    body=[];
    continue;
   }
  }
  (depth?body:header).push(token);
 }
 check(!depth&&!header.length,bad);
 for(const id of requires)check(levels.get(id)==='level nominal','Confirm nominal '+id+' provisioning on this target.');
 if(kinds.includes(filter))for(const [module,level] of levels){
  check(requires.includes(module)||level==='level none','The URL filter recovery record covers APM, ASM, LTM and SWG only.');
 }
 return {objects,keys};
}

// Keep the fields order-independent, but require every requested property
// once, with no extra members, rules, contexts or profile bindings.
function exact(body,fields){
 let rest=body;
 const remaining=[...fields];
 while(remaining.length){
  const index=remaining.findIndex(f=>rest===f||rest.startsWith(f+' '));
  if(index<0)return false;
  const [field]=remaining.splice(index,1);
  rest=rest.slice(field.length).trimStart();
 }
 return !rest;
}

function creation({module,task,kind,objectLabel,valueLabel,object,value,requires=[module],valid=name,
                   edit,fields,also=[],prerequisite=()=>{},hold}){
 const types=Object.freeze([kind,...also]);
 const [before,after]=edit.split('@');
 const prefix='create '+kind+' ';
 function compile(row){
  check(row&&(row.module===undefined||row.module===module)&&(row.task===undefined||row.task===task),
   'Choose the matching module and task.');
  check(path(row.object),'Choose a new /Common/ object with a name beginning with a letter, up to 63 letters, digits, hyphens or underscores.');
  if(kind===pem)check(identifier(row.value),'Choose a non-reserved gate rule name.');
  check(valid(row.value),valid===subnet?'Enter a unicast IPv4 network aligned to /28, such as 192.0.2.0/28.':
   valid===path?'Choose the /Common/ policy created in this pair.':
   valid!==name?'Use the fixed access-policy type.':
   'Use one word beginning with a letter, up to 63 letters, digits, hyphens or underscores.');
  return prefix+row.object+' '+before+row.value+after;
 }
 function parse(command){
  if(typeof command!=='string'||command.length>1024||!command.startsWith(prefix))return null;
  const boundary=command.indexOf(' ',prefix.length);
  if(boundary===-1)return null;
  const row={object:command.slice(prefix.length,boundary),
   value:command.slice(boundary+1+before.length,command.length-after.length)};
  try{return compile(row)===command?row:null}catch{return null}
 }
 function inspect(row,raw,prior){
  const command=compile(row);
  check(row.command===undefined||row.command===command,'The command no longer matches this task.');
  const {objects,keys}=inventory(raw,types,requires);
  const key=kind+' '+row.object;
  prerequisite(row,objects,prior);
  if(kind===lsn){
   for(const [other,body] of objects){
    if(other===key)continue;
    const range=body.match(/(?:^| )members \{ ([0-9./]+) \}(?: |$)/)?.[1];
    check(subnet(range)&&range!==row.value&&(exact(body,[members(range)])||exact(body,translation(range))),
     'Confirm non-overlapping translation pools. Only distinct IPv4 /28 networks are modeled.');
   }
  }
  return {key,objects,keys};
 }
 return Object.freeze({module,task,kind,objectLabel,valueLabel,object,value,
  requires:Object.freeze(requires),inventory:types,compile,parse,...(hold?{hold}:{}),
  inverse(row,raw,prior=[]){
   check(Array.isArray(prior)&&prior.length<=32,'Check the order of tasks.');
   const {key,keys}=inspect(row,raw,prior);
   check(!keys.has(key.toLowerCase()),'Choose a new object. The target already has this name.');
   for(const r of prior){
    if(!operations.some(op=>op.kind===kind&&op.module===r.module&&op.task===r.task))continue;
    check(r.object.toLowerCase()!==row.object.toLowerCase(),'Do not change the same object twice.');
    if(kind===lsn)check(subnet(r.value)&&r.value!==row.value,'Use distinct translation networks.');
   }
   check(!hold,hold);
   return 'delete '+key;
  },
  readback(row,raw){
   try{
    const {key,objects}=inspect(row,raw);
    return objects.has(key)&&exact(objects.get(key),fields(row.value));
   }catch{return false}
  }
 });
}
const description={valueLabel:'Description (one word)',value:'qa',edit:'description @',fields:s=>['description '+s]};
const members=s=>'members { '+s+' }';
const translation=s=>['mode napt',members(s),'translation-port-range 4000-5000','client-connection-limit 100'];
const network={module:'cgnat',kind:lsn,valueLabel:'Translation network (IPv4 /28)',valid:subnet,value:'192.0.2.0/28'};

export const operations=Object.freeze([
 // RC.88's APM-only URL-filter validation was discarded. RC.46's
 // successful live inverse was on the separate four-module control.
 creation({...description,module:'swg',task:'URL filter',kind:filter,
  objectLabel:'New detached URL filter',object:'/Common/qa_filter',requires:['apm','asm','ltm','swg']}),
 creation({...description,module:'fps',task:'Protection profile',kind:fps,
  objectLabel:'New detached anti-fraud profile',object:'/Common/qa_fraud'}),
 creation({module:'pem',task:'Enforcement policy',kind:pem,objectLabel:'New detached PEM policy',
  object:'/Common/qa_subscriber',valueLabel:'Enabled gate rule name (precedence 10)',value:'qa_gate',
  edit:'status enabled rules add { @ { precedence 10 gate-status enabled } }',
  fields:s=>['status enabled','rules { '+s+' { precedence 10 gate-status enabled } }']}),
 creation({...network,task:'LSN pool',objectLabel:'New LSN pool',object:'/Common/qa_lsn',
  edit:'members add { @ }',fields:s=>[members(s)]}),
 creation({...network,task:'Translation settings',objectLabel:'New NAPT pool (ports 4000–5000, client limit 100)',
  object:'/Common/qa_lsn',edit:'mode napt members add { @ } translation-port-range 4000-5000 client-connection-limit 100',
  fields:translation})
]);

// Excluded from operations. The recorded forward transaction included
// both objects, but MCPD rejected its combined inverse. These typed forms
// can inspect a pair without providing a deployment-capable inverse.
const policy='apm policy access-policy',profile='apm profile access',log='apm log-setting';
const logFields='log-settings { /Common/default-log-setting }';
const hold='MCPD 01070295 rejected combined access profile creation and deletion. Both lab copies restored the fixed pair with a separate profile-first reversal. Verify the inverse for your exact pair.';
const pair={module:'apm',requires:['apm','ltm'],hold};
function binding(value){
 return ['access-policy '+value,logFields];
}
function matched(objects,key){
 return objects.has(log+' /Common/default-log-setting')&&objects.get(policy+' '+key)==='type access-policy';
}
export const reviewOnly=Object.freeze([
 creation({...pair,task:'Access policy',kind:policy,objectLabel:'New paired access policy',
  object:'/Common/qa_access',valueLabel:'Policy type',value:'access-policy',valid:s=>s==='access-policy',
  edit:'type @',fields:()=>['type access-policy'],also:[profile,log],
  prerequisite:({object},objects,prior)=>{
   if(prior)return;
   check(matched(objects,object)&&[...objects].some(([key,body])=>
    key.startsWith(profile+' /Common/')&&exact(body,binding(object))),'Associate the policy with an access profile.');
  }}),
 creation({...pair,task:'Access profile',kind:profile,objectLabel:'New detached access profile',
  object:'/Common/qa_ap',valueLabel:'Paired access policy',value:'/Common/qa_access',valid:path,
  edit:'access-policy @ log-settings add { /Common/default-log-setting }',fields:binding,also:[policy,log],
  prerequisite:({value},objects,prior)=>{
   if(prior)return;
   check(matched(objects,value),'Confirm the referenced policy and default log setting.');
  }})
]);
