// Bounded forms from the RC.46 standalone merge and removal exercises.
// Wizard input never supplies Tcl. The transaction controller still has to
// confirm provisioning, read the named families and verify each device batch.
const analytics='ltm profile analytics',logging='security log profile';
const rule='ltm rule',virtual='ltm virtual',parent='/Common/analytics';
const check=(ok,reason)=>{if(!ok)throw Error(reason)};
const label=s=>typeof s==='string'&&/^[A-Za-z][A-Za-z0-9_-]{0,62}$/.test(s)&&!/^(all|none|default)$/i.test(s);
const path=s=>typeof s==='string'&&s.startsWith('/Common/')&&label(s.slice(8))&&!/\/(recursive|glob|regex)$/i.test(s);
const checkPath=s=>check(path(s),'Use a /Common/ name starting with a letter and up to 63 letters, digits, hyphens or underscores.');

// Read balanced top-level stanzas only. A nested name, a description or a
// fragment of another rule cannot supply a dependency or prove a creation.
// Accept Common/name in a recursive listing and /Common/name in an export.
function inventory(base,requires){
 const bad='The appliance listing is incomplete or ambiguous.';
 check(typeof base==='string'&&base.length<=16777216,bad);
 base=base.replaceAll('\r\n','\n');
 check(!/[\r\0]/.test(base),bad);
 const entries=new Map();
 let depth=0,quoted=false,key,start;
 for(let i=0;i<base.length;i++){
  if(!depth){
   if(base[i]==='\n')continue;
   const brace=base.indexOf('{',i);
   check(brace>i,bad);
   const header=base.slice(i,brace).trimEnd();
   check(/^[a-z][^{}\n\r\t]*$/.test(header)&&!header.includes('  '),bad);
   key=null;
   for(const kind of [analytics,logging,rule,virtual,'sys provision']){
    if(!header.startsWith(kind+' '))continue;
    const token=header.slice(kind.length+1);
    check(/^(?:"[^"\\]+"|[^\s"\\]+)$/.test(token),bad);
    const id=token.replaceAll('"','');
    if(kind==='sys provision'){
     const name=id.replace(/^\/?Common\//,'');
     check(/^[a-z][a-z0-9-]*$/.test(name),bad);
     key=kind+' '+name;
    }else{
     check(/^\/?[\w.-]+\/[^/]+(?:\/[^/]+)*$/.test(id),bad);
     key=kind+' '+(id.startsWith('/')?'':'/')+id;
    }
    check(!entries.has(key),bad);
    break;
   }
   i=brace;
   start=brace+1;
   depth=1;
  }else if(base[i]==='\\')i++;
  else if(base[i]==='"')quoted=!quoted;
  else if(!quoted&&base[i]==='{')depth++;
  else if(!quoted&&base[i]==='}'&&--depth===0){
   check(i+1===base.length||base[i+1]==='\n',bad);
   if(key)entries.set(key,base.slice(start,i).trim());
  }
 }
 check(!quoted&&!depth,bad);
 for(const name of requires)check(entries.get('sys provision '+name)==='level nominal',
  'Confirm nominal '+name+' provisioning in the target inventory.');
 return entries;
}
function lookup(base,kind,name){
 const key=kind+' '+name,folded=key.toLowerCase();
 // Apply the same collision rule used for creation to both readbacks
 // and existing listener references. Never resolve a case variant.
 for(const candidate of base.keys())if(candidate!==key&&candidate.toLowerCase()===folded)
  throw Error('Check the spelling and case of the referenced object. The inventory is ambiguous.');
 return base.get(key);
}
function knownRule(base,name){
 const body=lookup(base,rule,name);
 return body!==undefined&&/^when[ \t]+HTTP_REQUEST[ \t]+\{\s*return\s*\}$/.test(body);
}
function operation(spec,format,extract,undo,verify){
 const compile=row=>{
  check(row&&(row.module===undefined||row.module===spec.module)&&(row.task===undefined||row.task===spec.task),
   'Choose the matching module and task.');
  checkPath(row.object);
  return format(row.object,row.value);
 };
 const validate=row=>{
  // Capture only typed fields. Never splice a field from a device listing
  // or a suggested inverse into the command.
  const fields={module:row.module,task:row.task,object:row.object,value:row.value};
  const command=compile(fields);
  check(row.command===undefined||row.command===command,'The command does not match this operation.');
  return fields;
 };
 const parse=command=>{
  if(typeof command!=='string'||command.length>1024)return null;
  try{
   const [object,value]=extract(command.split(' '));
   const row={object,value};
   if(compile(row)===command)return row;
  }catch{}
  return null;
 };
 return Object.freeze({...spec,requires:Object.freeze(spec.requires),compile,parse,
  inventory:Object.freeze(spec.kind===virtual?[virtual,rule]:[spec.kind]),
  inverse(row,base,prior=[]){
   row=validate(row);
   check(Array.isArray(prior)&&prior.length<=32&&!prior.some(r=>typeof r.object==='string'&&r.object.toLowerCase()===row.object.toLowerCase()&&
    operations.some(op=>op.kind===spec.kind&&op.module===r.module&&op.task===r.task)),
    'Do not edit the same object twice in a transaction.');
   return undo(row,inventory(base,spec.requires));
  },
  readback(row,base,before){
   try{
    row=validate(row);
    return verify(row,inventory(base,spec.requires),spec.kind===virtual?inventory(before,spec.requires):null)===true;
   }catch{return false}
  }
 });
}
function create(spec,fields,read,dependency=()=>true){
 const {kind}=spec;
 const word=1+kind.split(' ').length;
 return operation(spec,
  (name,value)=>'create '+kind+' '+name+' '+fields(name,value),
  parts=>[parts[word],kind===rule?'HTTP_REQUEST':parts[word+2]],
  (row,base)=>{
   const key=(kind+' '+row.object).toLowerCase();
   check(![...base.keys()].some(k=>k.toLowerCase()===key),'Choose a new object name. This operation cannot replace an existing object.');
   check(dependency(base),'The required parent profile is missing from this inventory.');
   return 'delete '+kind+' '+row.object;
  },
  (row,base)=>dependency(base)&&read(row,base));
}

const avr=create({
 module:'avr',task:'Analytics profile',kind:analytics,requires:['avr','ltm'],
 objectLabel:'New HTTP analytics profile',valueLabel:'Parent profile (/Common/analytics)',
 object:'/Common/qa_avr',value:parent
},(name,value)=>{
 check(name!==parent&&value===parent,'Choose a new profile inheriting from /Common/analytics.');
 return 'defaults-from '+parent;
},(row,base)=>/^defaults-from\s+\/?Common\/analytics$/.test(lookup(base,analytics,row.object)),
 base=>lookup(base,analytics,parent)!==undefined);

const log=create({
 module:'security',task:'Logging profile',kind:logging,requires:['asm','ltm'],
 objectLabel:'New detached security logging profile',valueLabel:'Description (one word)',
 object:'/Common/qa_log',value:'qa'
},(_,value)=>{
 check(label(value),'Use a single description starting with a letter and up to 63 letters, digits, hyphens or underscores.');
 return 'description '+value;
},(row,base)=>lookup(base,logging,row.object)==='description '+row.value);

const ruleTemplate=(module,task)=>create({
 module,task,kind:rule,requires:['ltm'],object:'/Common/qa_rule',value:'HTTP_REQUEST',
 objectLabel:'New return-only iRule',valueLabel:'Event (HTTP_REQUEST only)'
},(_,event)=>{
 check(event==='HTTP_REQUEST','Use HTTP_REQUEST. The fixed rule only returns from the event.');
 return '{ when HTTP_REQUEST { return } }';
},(row,base)=>knownRule(base,row.object));

// Accept only an existing TCP and HTTP full proxy with no prior rules.
// Preserve the whole touched virtual server except its single attachment
// and the last-modified timestamp which TMOS updates on both operations.
function listener(row,base,attached){
 const bad='Use an existing TCP and HTTP virtual server without rules and a return-only HTTP_REQUEST iRule.';
 check(knownRule(base,row.value),bad);
 const body=lookup(base,virtual,row.object);
 check(body&&/^[A-Za-z0-9_./:{} \n\t-]+$/.test(body),bad);
 const tokens=body.match(/[{}]|[^\s{}]+/g);
 const fields=new Map();
 for(let i=0;i<tokens.length;){
  const key=tokens[i++];
  check(/^[a-z][a-z0-9-]*$/.test(key)&&!fields.has(key),bad);
  const start=i;
  if(tokens[i]==='{'){
   let depth=1;
   while(++i<tokens.length){
    if(tokens[i]==='{')depth++;
    if(tokens[i]==='}'&&--depth===0)break;
   }
   check(!depth,bad);
   i++;
  }else if(!['vlans-enabled','vlans-disabled','enabled','disabled'].includes(key)){
   check(tokens[i]&&tokens[i]!=='}',bad);
   i++;
  }
  fields.set(key,tokens.slice(start,i).join(' '));
 }
 check(fields.get('ip-protocol')==='tcp'&&fields.get('destination'),bad);
 const profiles=fields.get('profiles')?.replaceAll('/Common/','Common/');
 check(profiles==='{ Common/tcp { } Common/http { } }'||profiles==='{ Common/http { } Common/tcp { } }',bad);
 if(attached){
  const rules=fields.get('rules');
  check(rules==='{ '+row.value+' }'||rules==='{ '+row.value.slice(1)+' }',bad);
  fields.delete('rules');
 }else check(!fields.has('rules'),bad);
 if(fields.has('last-modified-time')){
  check(/^\d{4}-\d\d-\d\d:\d\d:\d\d:\d\d$/.test(fields.get('last-modified-time')),bad);
  fields.set('last-modified-time','<time>');
 }
 return JSON.stringify([...fields]);
}
const attach=operation({
 module:'irules',task:'Rule attachment',kind:virtual,requires:['ltm'],
 objectLabel:'Existing TCP and HTTP virtual server',valueLabel:'Existing return-only HTTP_REQUEST iRule',
 object:'/Common/qa_vip',value:'/Common/qa_rule'
},(name,value)=>{
 checkPath(value);
 return 'modify ltm virtual '+name+' rules { '+value+' }';
},parts=>[parts[3],parts[6]],(row,base)=>{
 listener(row,base,false);
 return 'modify ltm virtual '+row.object+' rules none';
},(row,after,before)=>listener(row,before,false)===listener(row,after,true));

// The two wizard labels describe the same rule declaration. Reporting
// settings, telemetry destinations and customer Tcl remain outside this set.
export const operations=Object.freeze([avr,log,ruleTemplate('ltm','iRule'),ruleTemplate('irules','Rule reference'),attach]);
