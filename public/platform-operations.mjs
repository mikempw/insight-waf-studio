// Standalone creates only. No enrollment, deploy, trust or TLS handshake
// result can be inferred from a successful parse or an offline inverse.
const ssl='ltm profile client-ssl',certificate='sys file ssl-cert',partition='auth partition';
const app='sys application service',link='gtm link',dc='gtm datacenter';
const bundle='/Common/ca-bundle.crt',parent='/Common/clientssl';
const check=(ok,message)=>{if(!ok)throw Error(message)};
const label=name=>typeof name==='string'&&/^[A-Za-z][A-Za-z0-9_-]{0,62}$/.test(name)&&
 !/^(common|all|none|default|root|recursive|glob|regex|shared|system|datagroup)$/i.test(name);
const path=s=>typeof s==='string'&&s.startsWith('/Common/')&&label(s.slice(8));
const absolute=s=>s.startsWith('Common/')?'/'+s:s;
function unicast(s){
 if(typeof s!=='string'||s.length>15)return false;
 const parts=s.split('.');
 if(parts.length!==4||parts.some(p=>!/^(0|[1-9]\d{0,2})$/.test(p)||+p>255))return false;
 const [a,b]=parts.map(Number);
 return a>0&&a<224&&a!==127&&!(a===169&&b===254);
}

// Scope each check to complete top-level declarations. A reference inside a
// description or nested block cannot supply an object or prove its absence.
function inventory(raw,kinds,requires){
 const bad='Check the complete platform inventory on this device.';
 check(typeof raw==='string'&&raw.length<=16777216&&!raw.includes('\0'),bad);
 const db=new Map(),names=new Set();
 let depth=0,header=[],key,body;
 for(const [token] of raw.matchAll(/"(?:[^"\\]|\\.)*"|[{}"]|[^{}"\s]+/g)){
  check(token!=='"',bad);
  if(token==='{'){
   if(depth++===0){
    check(header.length>=2&&header.length<=8,bad);
    const name=header.pop(),kind=header.join(' ');
    key=null;
    if(kinds.includes(kind)||kind==='sys provision'){
     if(kind===partition||kind==='sys provision'){
      check(/^[\w.-]+$/.test(name),bad);
      key=kind+' '+name;
     }else{
      const full=absolute(name);
      check(/^\/[\w.-]+(?:\/[\w.-]+)+$/.test(full),bad);
      key=kind+' '+full;
     }
     check(!names.has(key.toLowerCase()),bad);
     names.add(key.toLowerCase());
    }else{
     const heading=kind+' '+name;
     check(![...kinds,'sys provision'].some(k=>heading===k||heading.startsWith(k+' ')),bad);
    }
    body=[];
    header=[];
    continue;
   }
  }else if(token==='}'){
   check(depth>0,bad);
   if(!--depth){
    if(key)db.set(key,body.join(' '));
    continue;
   }
  }
  if(!depth)header.push(token);
  else if(key)body.push(absolute(token));
 }
 check(!depth&&!header.length,bad);
 for(const name of requires)check(db.get('sys provision '+name)==='level nominal',
  'Confirm nominal '+name+' provisioning on the target.');
 return {db,names};
}

function create({module,task,kind,objectLabel,valueLabel,object,value,address,
 requires=['ltm'],dependencies=[],edit,validate,inspect,readback:matches,matchListing,separateInverse}){
 const kinds=Object.freeze([kind,...dependencies]);
 const pattern=('create '+kind+' $object'+(edit?' '+edit:'')).split(' ');
 function compile(row){
  check(row&&(row.module===undefined||row.module===module)&&(row.task===undefined||row.task===task),
   'Choose the matching platform task.');
  check(kind===partition?label(row.object):path(row.object),
   kind===partition?'Enter a new partition name without a path or reserved word.':
    'Enter a new /Common/ name starting with a letter and up to 63 letters, digits, hyphens or underscores.');
  validate(row);
  return pattern.map(t=>t.startsWith('$')?row[t.slice(1)]:t).join(' ');
 }
 function parse(command){
  if(typeof command!=='string'||command.length>1024)return null;
  const tokens=command.split(' ');
  if(tokens.length!==pattern.length)return null;
  const row={};
  for(const [i,t] of pattern.entries()){
   if(t.startsWith('$'))row[t.slice(1)]=tokens[i];
   else if(t!==tokens[i])return null;
  }
  if(!edit)row.value=value;
  try{return compile(row)===command?row:null}catch{return null}
 }
 function verify(input,raw){
  const row=parse(compile(input));
  check(row&&(input.command===undefined||input.command===compile(row)),'The command does not match this task.');
  const {db,names}=inventory(raw,kinds,requires);
  const key=kind+' '+row.object;
  inspect(row,db,key);
  return {db,names,key,row};
 }
 return Object.freeze({module,task,kind,objectLabel,valueLabel,object,value,
  ...(module==='cm'||separateInverse?{candidateOnly:true,deploymentEnabled:false}:{}),
  ...(address?{address,addressLabel:'Router IPv4 address'}:{}),
  requires:Object.freeze(requires),inventory:kinds,compile,parse,
  inverse(input,raw,prior=[]){
   const {names,key,row}=verify(input,raw);
   check(!names.has(key.toLowerCase()),'Choose a new object. Deleting an existing object cannot restore it.');
   check(Array.isArray(prior)&&prior.length<=32,'Check the earlier tasks in this transaction.');
   if(separateInverse)return separateInverse(raw,prior);
   for(const r of prior){
    if(r.module!==module||r.task!==task)continue;
    check(r.object.toLowerCase()!==row.object.toLowerCase(),'Do not create the same object twice.');
    if(kind===link)check(r.address!==row.address,'Select a different router for each link.');
   }
   return 'delete '+key;
  },
  readback(input,raw,before){
   try{
    const {row,db,key}=verify(input,raw);
    if(matchListing)return matchListing(row,db,raw,before)===true;
    return db.has(key)&&matches(row,db.get(key))===true;
   }catch{return false}
  }
 });
}

// Accept only an explicit chain on the named profile or its single default
// cert-key-chain entry. No passphrases, other key pairs or inherited chains.
function chainMatches(_,body){
 const fields=body.split(' ');
 const options=new Map();
 for(let i=0;i<fields.length;){
  const k=fields[i++];
  if(options.has(k)||i===fields.length)return false;
  if(k==='cert-key-chain'){
   if(fields[i++]!=='{'||fields[i++]!=='default'||fields[i++]!=='{')return false;
   const pair=new Map();
   for(let j=0;j<3;j++)pair.set(fields[i++],fields[i++]);
   if(pair.get('cert')!=='/Common/default.crt'||pair.get('key')!=='/Common/default.key'||
    pair.get('chain')!==bundle||fields[i++]!=='}'||fields[i++]!=='}')return false;
   options.set(k,true);
  }else options.set(k,fields[i++]);
 }
 if(options.get('defaults-from')!==parent||(!options.has('chain')&&!options.has('cert-key-chain')))return false;
 if(options.has('cert')!==options.has('key')||(!options.has('cert')&&!options.has('cert-key-chain')))return false;
 const expected=new Map([['defaults-from',parent],['chain',bundle],['cert-key-chain',true],
  ['cert','/Common/default.crt'],['key','/Common/default.key'],['inherit-certkeychain','false'],
  ['inherit-ca-certkeychain','true'],['app-service','none']]);
 return [...options].every(([k,v])=>expected.get(k)===v);
}

const chain=create({
 module:'sys-file',task:'Chain reference',kind:ssl,object:'/Common/studio_chain',value:bundle,
 objectLabel:'New client SSL profile',valueLabel:'Chain file (/Common/ca-bundle.crt)',
 // A chain alone produced MCPD 01070315:3. Explicitly bind both lab
 // references. Never collect or transmit the certificate or key content.
 dependencies:[certificate],edit:'defaults-from /Common/clientssl cert /Common/default.crt key /Common/default.key chain $value',
 validate:row=>check(row.value===bundle&&!/^\/Common\/clientssl(?:-insecure-compatible)?$/i.test(row.object),
  'Use a new profile inheriting from /Common/clientssl and the built-in /Common/ca-bundle.crt.'),
 inspect:(_,db)=>check(db.has(ssl+' '+parent)&&db.has(certificate+' '+bundle),
  'Include the parent client SSL profile and the built-in CA bundle in the inventory.'),
 readback:chainMatches
});

const tenant=create({
 module:'auth',task:'Partition',kind:partition,object:'qa_studio',value:'empty',
 objectLabel:'New partition name',valueLabel:'Initial settings (empty)',edit:'',
 validate:row=>check(row.value==='empty','Only empty partitions without roles or assignments are supported.'),
 inspect:(_,db)=>check(db.has('auth partition Common'),'Include the Common partition in the inventory.'),
 readback:(_,body)=>body===''||body==='default-route-domain 0'
});

// A root recursive listing on the combined VE showed a nested service
// and a folder owned by that service. Keep the exact distinction between
// root-relative names and the absolute app-service reference.
function serviceMatches({object},db,raw,before){
 const name=object.slice(8),folder=object+'.app',nested=folder+'/'+name;
 if(!db.has(app+' '+nested)||!db.has('sys folder '+folder))return false;
 const inherited='    device-group none\n    inherited-devicegroup true\n    inherited-traffic-group true\n';
 const group='    traffic-group Common/traffic-group-1\n';
 const service=app+' '+nested.slice(1)+' {\n'+inherited+
  '    lists none\n    metadata none\n    strict-updates disabled\n    tables none\n'+group+'    variables none\n}\n';
 const owned='sys folder '+folder.slice(1)+' {\n    app-service '+nested+'\n'+inherited+group+'}\n';
 const text=raw.replaceAll('\r\n','\n');
 const start=text.indexOf(service),end=text.indexOf(owned,start+service.length);
 if(start<0||end<0||(start&&text[start-1]!=='\n')||text[end-1]!=='\n')return false;
 const rest=text.slice(0,start)+text.slice(start+service.length,end)+text.slice(end+owned.length);
 // Reject other references, flat or case-folded names, aliases, and any
 // other changes when the caller supplies the scoped original listing.
 if(/qa_app/i.test(rest))return false;
 return before===undefined||typeof before==='string'&&before.length<=16777216&&rest===before.replaceAll('\r\n','\n');
}
const serviceModules=['apm','asm','ltm'];
const service=create({
 module:'app',task:'Application service',kind:app,object:'/Common/qa_app',value:'none',
 objectLabel:'New empty application service',valueLabel:'Template (none)',edit:'template $value',
 validate:row=>check(row.value==='none','Only a new application service without a template is supported.'),
 requires:serviceModules,dependencies:['sys folder'],matchListing:serviceMatches,
 inspect:(row,db)=>{
  check(row.object==='/Common/qa_app','Only the measured /Common/qa_app service has a separate removal preview.');
  for(const [key,level] of db){
   if(!key.startsWith('sys provision '))continue;
   const id=key.slice('sys provision '.length);
   check(/^[a-z][a-z0-9-]*$/.test(id)&&level===(serviceModules.includes(id)?'level nominal':'level none'),
    'The example requires only APM, ASM and LTM at nominal levels.');
  }
 },
 // The combined create and flat deletion still fail with 01020036:3.
 // This is a separate post-create preview, never part of that transaction.
 separateInverse:(raw,prior)=>{
  check(!prior.length&&!/qa_app/i.test(raw),
   'Start with a separate change and no existing qa_app service, folder or references.');
  return 'delete sys application service /Common/qa_app.app/qa_app';
 }
});

const router=create({
 module:'lc',task:'Link',kind:link,object:'/Common/qa_link',value:'/Common/qa_dc',address:'192.0.2.36',
 objectLabel:'New link',valueLabel:'Existing data center',requires:['lc'],dependencies:[dc],
 edit:'datacenter $value router-addresses add { $address }',
 validate:row=>check(path(row.value)&&unicast(row.address),
  'Enter a /Common/ data center and a unicast router IPv4 address.'),
 inspect:(row,db,key)=>{
  check(db.has(dc+' '+row.value),'Include the existing data center in the inventory.');
  for(const [other,body] of db){
   if(other===key||!other.startsWith(link+' '))continue;
   const addresses=body.match(/(?:^| )router-addresses \{ ([^{}]+) \}(?= |$)/);
   check(addresses&&body.split('router-addresses').length===2&&
    addresses[1].split(' ').every(ip=>unicast(ip)&&ip!==row.address),
    'Check existing router address assignments. The new link needs a unique IPv4 router.');
  }
 },
 readback:(row,body)=>{
  const site='datacenter '+row.value,routers='router-addresses { '+row.address+' }';
  return body===site+' '+routers||body===routers+' '+site;
 }
});

// The paired, discarded trials cover only these two empty objects. There
// is no member list, trust, traffic assignment, sync or failover operation.
function detached(task,kind,objectLabel,valueLabel,edit,value){
 return create({module:'cm',task,kind,object:'/Common/qa_group',objectLabel,valueLabel,edit,value,
  validate:row=>check(row.value===value&&
   !(kind==='cm device-group'&&/^\/Common\/(?:gtm|datasync-device-.*-dg)$/i.test(row.object))&&
   !/^\/Common\/(?:traffic-group-(?:local-only|1)|device_trust_group|datasync-global-dg)$/i.test(row.object),
   'Choose a new detached group name and keep the fixed settings.'),
  inspect:()=>{},
  readback:(_,body)=>body===edit.replace('$value',value)
 });
}
const traffic=detached('Traffic group','cm traffic-group','New detached traffic group',
 'Description (qa only)','description $value','qa');
const device=detached('Device group','cm device-group','New empty device group',
 'Group type (sync-only)','type $value','sync-only');

export const operations=Object.freeze([chain,tenant,service,router,traffic,device]);
