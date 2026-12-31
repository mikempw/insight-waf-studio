// Creation-only candidates. Discovery (test/rc30-topics.json) is not a
// successful write. In particular, the two cache types require fresh MCPD
// forward/inverse checks, readback and recovery on the enrolled target.
const check=(ok,message)=>{if(!ok)throw Error(message)};
const simple=s=>typeof s==='string'&&/^[A-Za-z][A-Za-z0-9_-]{0,62}$/.test(s)&&!/^(none|all|default)$/i.test(s);
const path=s=>typeof s==='string'&&s.startsWith('/Common/')&&simple(s.slice(8))&&!/\/(recursive|glob|regex)$/i.test(s);
function domain(s){
 if(typeof s!=='string'||!s.startsWith('/Common/')||s.length>180)return false;
 const parts=s.slice(8).split('.');
 return parts.length>1&&parts.every(label=>/^[a-z][a-z0-9-]{0,62}$/.test(label)&&!label.endsWith('-'));
}
function unicast(s){
 if(typeof s!=='string'||s.length>15)return false;
 const octets=s.split('.');
 if(octets.length!==4||!octets.every(v=>/^(0|[1-9][0-9]{0,2})$/.test(v)&&+v<256))return false;
 const [a,b]=octets.map(Number);
 return a>0&&a!==127&&a<224&&!(a===169&&b===254);
}
const absolute=token=>token.startsWith('Common/')?'/'+token:token;

// Parse complete, named objects from the scoped recursive inventory. Never
// treat a nested reference or text in a quoted description as a declaration.
function listing(raw,requires,inventory,scopedResolver){
 const bad='Expected complete DNS inventory from the target.';
 check(typeof raw==='string'&&raw.length<=16777216&&!/[\0\\]/.test(raw),bad);
 const db=new Map();
 let depth=0,key,header=[],body=[],scoped=false;
 for(const [token] of raw.matchAll(/"(?:[^"\\]|\\.)*"|[{}"]|[^{}"\s]+/g)){
  check(token!=='"',bad);
  if(token==='{'){
   if(depth++===0){
    check(header.length>=3&&header.length<=6,bad);
    key=header.join(' ');
    if(key.startsWith('sys provision ')){
     check(header.length===3,bad);
     key='sys provision '+header[2].replace(/^\/Common\//,'');
    }else if(scopedResolver&&key===caches[1]+' '+scopedResolver.slice(8)){
     // Only a read of this exact /Common resolver may use the local name.
     // Keep the scope to check the corresponding route-domain spelling.
     key=caches[1]+' '+scopedResolver;
     scoped=true;
    }else{
     for(const kind of inventory)if(key===kind||key.startsWith(kind+' ')){
      check(/^\/[\w.-]+\/[\w.-]+$/.test(key.slice(kind.length+1)),bad);
     }
    }
    check(!db.has(key),bad);
    header=[];
    continue;
   }
  }else if(token==='}'){
   check(depth>0,bad);
   if(--depth===0){
    db.set(key,body);
    body=[];
    continue;
   }
  }
  (depth?body:header).push(absolute(token));
 }
 check(!depth&&!header.length,bad);
 for(const name of requires){
  check(db.get('sys provision '+name)?.join(' ')==='level nominal','Check nominal '+name+' provisioning on this device.');
 }
 return {db,scoped};
}

// Permit a different order of top-level properties. Every property and
// every nested token must be accounted for exactly once.
function exact(body,fields){
 const remaining=fields.map(text=>text.split(' '));
 let i=0;
 while(i<body.length){
  const index=remaining.findIndex(parts=>parts.every((token,j)=>body[i+j]===token));
  if(index<0)return false;
  i+=remaining.splice(index,1)[0].length;
 }
 return !remaining.length;
}
function operation({kind,module,task,objectLabel,object,valueLabel,value,address,
                    suffix,validate,fields,dependencies=()=>[],inventory=[],conflict=()=>false}){
 const pattern=('create '+kind+' $object '+suffix).split(' ');
 const requires=Object.freeze(module==='ltm-dns'?['ltm']:address?['gtm','ltm']:['gtm']);
 const types=Object.freeze([kind,...inventory]);
 function compile(row){
  check(row&&(row.module===undefined||row.module===module)&&(row.task===undefined||row.task===task),
   'Choose the matching DNS task.');
  check(kind==='gtm wideip a'?domain(row.object):path(row.object),
   kind==='gtm wideip a'?'Enter a lowercase DNS name such as /Common/app.example.org.':
    'Use a /Common/ name starting with a letter and up to 63 letters, digits, underscores or hyphens.');
  check(typeof row.value==='string','Enter the DNS setting.');
  validate(row);
  return pattern.map(token=>token.startsWith('$')?row[token.slice(1)]:token).join(' ');
 }
 function parse(command){
  if(typeof command!=='string'||command.length>1024)return null;
  const tokens=command.split(' '),row={};
  if(tokens.length!==pattern.length)return null;
  for(const [i,token] of pattern.entries()){
   if(token.startsWith('$'))row[token.slice(1)]=tokens[i];
   else if(tokens[i]!==token)return null;
  }
  try{return compile(row)===command?row:null}catch{return null}
 }
 function inspect(row,base,prior=[],readback=false){
  const command=compile(row);
  check(row.command===undefined||row.command===command,'The DNS command no longer matches this task.');
  const {db,scoped}=listing(base,requires,types,readback&&kind===caches[1]?row.object:null);
  const key=kind+' '+row.object;
  check(Array.isArray(prior)&&prior.length<=32,'Check DNS dependencies.');
  for(const earlier of prior){
   const op=operations.find(o=>o.module===earlier.module&&o.task===earlier.task);
   if(!op)continue;
   check(!(earlier.object.toLowerCase()===row.object.toLowerCase()&&(op.kind===kind||caches.includes(kind)&&caches.includes(op.kind)))&&
    !(address&&op.kind===kind&&earlier.address===row.address),'Duplicate DNS object or address in this transaction.');
  }
  for(const dependency of dependencies(row)){
   if(kind==='gtm wideip a'){
    const pool=operations.find(op=>op.kind==='gtm pool a');
    const matches=prior.filter(r=>r.module===pool.module&&r.task===pool.task&&r.object===row.value);
    if(matches.length){
     check(matches.length===1,'Use exactly one A pool before the Wide IP.');
     pool.inverse(matches[0],base);
     continue;
    }
   }
   check(db.has(dependency),'Missing DNS prerequisite: '+dependency+'.');
  }
  for(const [other,body] of db){
   if(other===key)continue;
   check(other.toLowerCase()!==key.toLowerCase()&&!conflict(row,other,body),
    'The DNS name or destination conflicts with an existing object.');
  }
  return {key,body:db.get(key),scoped};
 }
 return Object.freeze({module,task,objectLabel,valueLabel,object,value,kind,
  ...(address?{addressLabel:'Listener IPv4 address (UDP port 53)',address}:{}),
  requires,inventory:types,
  compile,parse,
  inverse(row,base,priorRows=[]){
   const {key,body}=inspect(row,base,priorRows);
   check(!body,'Choose a new DNS object. Studio cannot undo changes to an existing object with a delete.');
   return 'delete '+key;
  },
  readback(row,base){
   try{
    const {body,scoped}=inspect(row,base,[],true);
    return !!body&&fields(row,scoped).some(expected=>exact(body,expected));
   }catch{return false}
  }
 });
}

const description={
 valueLabel:'Description (one word)',suffix:'description $value',
 validate:({value})=>check(simple(value),
  'Enter a description starting with a letter and up to 63 letters, digits, underscores or hyphens.'),
 fields:({value})=>[['description '+value]]
};
const caches=['ltm dns cache transparent','ltm dns cache resolver','ltm dns cache validating-resolver'];
function cache(task,kind,object,label){
 return operation({...description,module:'ltm-dns',task,kind,object,objectLabel:label,value:'Regional',
  fields:kind===caches[1]?({value},scoped)=>[
   ['description '+value,'route-domain '+(scoped?'0':'/Common/0')]
  ]:description.fields,
  inventory:caches.filter(k=>k!==kind),
  conflict:({object},other)=>caches.some(k=>other.toLowerCase()===k+' '+object.toLowerCase())});
}
export const operations=Object.freeze([
 operation({
  module:'ltm-dns',task:'DNS profile',kind:'ltm profile dns',
  objectLabel:'New DNS profile',object:'/Common/studio_dns',valueLabel:'Parent DNS profile',value:'/Common/dns',
  suffix:'defaults-from $value',
  validate:({object,value})=>check(value==='/Common/dns'&&object!==value,'Inherit from /Common/dns using a new name.'),
  dependencies:({value})=>['ltm profile dns '+value],
  fields:({value})=>[['defaults-from '+value]]
 }),
 cache('Cache',caches[0],'/Common/studio_cache','New transparent DNS cache'),
 cache('Resolver',caches[1],'/Common/studio_resolver','New DNS resolver cache'),
 // RC.29 lab commands are transactions. A GTM listener is not a valid
 // merge-file declaration on the measured 17.5.1.6 build.
 operation({
  module:'gtm',task:'DNS pool',kind:'gtm pool a',
  objectLabel:'New A pool',object:'/Common/studio_dns_pool',valueLabel:'Fixed fallback IPv4 address',value:'192.0.2.81',
  suffix:'load-balancing-mode fallback-ip fallback-ip $value',
  validate:({value})=>check(unicast(value),'Use a unicast IPv4 fallback address.'),
  fields:({value})=>[['load-balancing-mode fallback-ip','fallback-ip '+value]]
 }),
 operation({
  module:'gtm',task:'Wide IP',kind:'gtm wideip a',
  objectLabel:'New A record name',object:'/Common/shop.example.invalid',
  valueLabel:'Existing A pool',value:'/Common/studio_dns_pool',
  suffix:'pools add { $value { order 0 } }',
  validate:({value})=>check(path(value),'Enter an A pool path such as /Common/studio_dns_pool.'),
  inventory:['gtm pool a'],dependencies:({value})=>['gtm pool a '+value],
  fields:({value})=>[['pools { '+value+' { order 0 } }']]
 }),
 operation({...description,module:'gtm',task:'Data center',kind:'gtm datacenter',
  objectLabel:'New data center',object:'/Common/studio_east',value:'East'}),
 operation({
  module:'gtm',task:'DNS listener',kind:'gtm listener',
  objectLabel:'New DNS listener',object:'/Common/studio_dns_udp',
  valueLabel:'Allowed VLAN',value:'/Common/studio_client',address:'192.0.2.53',
  suffix:'address $address port 53 ip-protocol udp profiles add { /Common/dns { } /Common/udp { } } vlans add { $value } vlans-enabled',
  validate:({value,address})=>check(path(value)&&unicast(address),'Enter a /Common/ VLAN and a unicast IPv4 listener address.'),
  inventory:['net vlan','ltm profile udp','ltm profile dns','ltm virtual'],
  dependencies:({value})=>['net vlan '+value,'ltm profile udp /Common/udp','ltm profile dns /Common/dns'],
  conflict:({object,address},other,body)=>{
   if(!/^(gtm listener|ltm virtual) /.test(other))return false;
   // The fixed listener has no route-domain override. An explicit %0
   // on an existing listener or virtual cannot establish a free address.
   return other.toLowerCase()==='ltm virtual '+object.toLowerCase()||
    body.some(token=>token.split('/').at(-1).split(':')[0].replace(/%0$/,'')===address);
  },
  fields:({value,address})=>['53','domain'].map(port=>[
   'address '+address,'port '+port,'ip-protocol udp','profiles { /Common/dns { } /Common/udp { } }',
   'vlans { '+value+' }','vlans-enabled'
  ])
 })
]);
