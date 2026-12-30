// Typed singleton changes for a controller-supplied scoped listing. Project
// effective settings only after checking actual stanza presence separately.
// RC.47/52 observed a residual analytics stanza after first use. A default
// value or a clean validation-only response cannot establish restoration.
const check=(ok,message)=>{if(!ok)throw Error(message)};
const missing='Read the complete original settings before making this change.';
const malformed='The settings are incomplete, duplicated or outside the supported format.';
const ntp='sys ntp',dns='sys dns',logging='sys syslog';
const schedule='sys url-db download-schedule urldb',telemetry='analytics global-settings';
const disabled='offbox-protocol none offbox-tcp-addresses none offbox-tcp-port 0';

function ipv4(value){
 if(typeof value!=='string'||value.length>15)return false;
 const octets=value.split('.');
 return octets.length===4&&octets.every(v=>/^(0|[1-9]\d{0,2})$/.test(v)&&+v<=255);
}
function unicast(value){
 if(!ipv4(value))return false;
 const [a,b]=value.split('.').map(Number);
 return a>0&&a!==127&&a<224&&!(a===169&&b===254);
}
function timeServer(value){
 return unicast(value)||typeof value==='string'&&value.length<=253&&/\.[a-z]{2,63}$/.test(value)&&
  value.split('.').every(label=>/^[a-z0-9][a-z0-9-]{0,62}$/.test(label)&&!label.endsWith('-'));
}

// Find exactly one top-level singleton, never a reference in a nested block.
// Keep unrelated scoped objects opaque. No quoting, escaping, free-form text
// or secrets are accepted as fields of the selected singleton.
function fields(raw,kind){
 check(typeof raw==='string'&&raw.length&&raw.length<=16777216&&!raw.includes('\0'),missing);
 const text=raw.replaceAll('\r\n','\n');
 let found;
 for(let i=0;i<text.length;){
  while(i<text.length&&/[ \t\n]/.test(text[i]))i++;
  if(i===text.length)break;
  const open=text.indexOf('{',i);
  check(open>i,malformed);
  const head=text.slice(i,open);
  check(/^[a-z][\w-]*(?:[ \t]+[\w.:/%-]+){1,5}[ \t]+$/.test(head),malformed);
  const name=head.trimEnd().replace(/[ \t]+/g,' ');
  let depth=1,quoted=false;
  for(i=open+1;i<text.length&&depth;i++){
   if(text[i]==='\\')i++;
   else if(text[i]==='"')quoted=!quoted;
   else if(!quoted&&text[i]==='{')depth++;
   else if(!quoted&&text[i]==='}')depth--;
  }
  check(!quoted&&!depth&&(i===text.length||text[i]==='\n'),malformed);
  if(name!==kind)continue;
  check(found===undefined,malformed);
  found=text.slice(open+1,i-1);
 }
 check(found!==undefined,missing);
 check(!/[^a-zA-Z0-9.:/_{} \t\n-]/.test(found),malformed);
 const words=found.match(/[{}]|[^\s{}]+/g)??[];
 const out=new Map();
 for(let i=0;i<words.length;){
  const key=words[i++],start=i;
  check(/^[a-z][a-z0-9-]*$/.test(key)&&!out.has(key)&&words[i]&&words[i]!=='}',malformed);
  if(words[i++]==='{'){
   let depth=1;
   while(i<words.length&&depth){
    if(words[i]==='{')depth++;
    else if(words[i]==='}')depth--;
    i++;
   }
   check(!depth,malformed);
  }
  out.set(key,words.slice(start,i).join(' '));
 }
 return out;
}
function list(value){
 if(value==='none')return [];
 check(value?.startsWith('{ ')&&value.endsWith(' }')&&value.length>4,missing);
 return value.slice(2,-2).split(' ');
}
function expected(kind,before){
 if(kind===dns){
  const values=list(before.get('name-servers'));
  check(values.length===0||values.length===1&&unicast(values[0]),
   'The original DNS setting must explicitly show none or one unicast IPv4 resolver.');
  return values;
 }
 if(kind===logging){
  const values=list(before.get('remote-servers'));
  const names=new Set();
  for(let i=0;i<values.length;i+=7){
   const [label,open,key,host,portKey,port,close]=values.slice(i,i+7);
   check(/^[A-Za-z][\w-]{0,62}$/.test(label)&&!names.has(label.toLowerCase())&&
    open==='{'&&key==='host'&&ipv4(host)&&portKey==='remote-port'&&/^[1-9]\d{0,4}$/.test(port)&&+port<=65535&&close==='}',malformed);
   names.add(label.toLowerCase());
  }
  check(!names.has('qa_studio'),'The remote logger qa_studio already exists.');
  return values;
 }
 return [];
}
function project(kind,value,before){
 const values=expected(kind,before);
 if(kind===dns){
  check(!values.includes(value),'This resolver is already configured.');
  before.set('name-servers','{ '+value+' }');
 }else if(kind===logging){
  check(!values.some((v,i)=>i%7===3&&v===value&&values[i+2]==='514'),'This log destination already exists.');
  before.set('remote-servers','{ '+[...values,'qa_studio { host '+value+' remote-port 514 }'].join(' ')+' }');
 }else if(kind===ntp){
  check(before.get('servers')==='none','Confirm that the original NTP server list is explicitly empty.');
  before.set('servers','{ '+value+' }');
 }else if(kind===schedule){
  check(before.get('status')===opposite(value),'Read the existing URL update status and choose a different setting.');
  before.set('status',value);
 }else{
  check(before.get('offbox-protocol')==='none'&&before.get('offbox-tcp-addresses')==='none'&&
   before.get('offbox-tcp-port')==='0','Confirm the existing analytics stanza and all three disabled export settings.');
  before.set('offbox-protocol','tcp');
  before.set('offbox-tcp-addresses','{ '+value+' }');
  before.set('offbox-tcp-port','514');
 }
 return before;
}
const opposite=v=>v==='true'?'false':'true';
function setting(module,task,kind,valueLabel,value,valid,template,reverse,allowed){
 const [left,right]=template.split('@');
 const prefix='modify '+kind+' ';
 function compile(row){
  check(row?.object===kind&&(row.module===undefined||row.module===module)&&(row.task===undefined||row.task===task),
   'Use the fixed system setting for this task.');
  check(valid(row.value),valid===timeServer?'Enter a lowercase DNS hostname or a unicast IPv4 time server.':
   kind===schedule?'Enter true or false for automatic URL updates.':'Enter a unicast IPv4 address for an approved destination.');
  return prefix+left+row.value+right;
 }
 function parse(command){
  if(typeof command!=='string'||command.length>1024||!command.startsWith(prefix+left))return null;
  const row={object:kind,value:command.slice(prefix.length+left.length,command.length-right.length)};
  try{return compile(row)===command?row:null}catch{return null}
 }
 function verifyCommand(row){
  const command=compile(row);
  check(row.command===undefined||row.command===command,'Recheck the current proposal.');
  return command;
 }
 function preimage(row,base){
  const settings=fields(base,kind);
  check([...settings.keys()].every(key=>allowed.includes(key)),malformed);
  const original=kind===dns?settings.get('name-servers'):undefined;
  const after=project(kind,row.value,settings);
  return {original,after};
 }
 function undo(row,original){
  // Both paired add/delete probes were inconclusive. Use only the two
  // replacement controls and reconstruct the inverse from the prior value.
  if(kind===dns)return original==='none'?prefix+'name-servers none':
   prefix+left+list(original)[0]+right;
  return prefix+reverse.replace('@',kind===schedule?opposite(row.value):row.value);
 }
 return Object.freeze({module,task,objectLabel:'System setting',valueLabel,object:kind,value,
  kind,singleton:true,requires:Object.freeze([]),compile,parse,
  inverse(row,base,prior=[]){
   verifyCommand(row);
   check(Array.isArray(prior)&&!prior.some(r=>r.object===kind),'Change each system setting only once per plan.');
   return undo(row,preimage(row,base).original);
  },
  validUndo(row,command,before){
   try{
    const forward=verifyCommand(row);
    // Two arguments check syntax only. At dispatch the controller must
    // supply its trusted preimage and recheck the reviewed baseline.
    // Even a constant inverse needs a usable preimage. In particular,
    // restoring default export fields cannot remove a first-use stanza.
    if(arguments.length!==2)return undo(row,preimage(row,before).original)===command;
    if(kind===dns)return command===prefix+'name-servers none'||
     (command!==forward&&parse(command)!==null);
    return undo(row)===command;
   }catch{return false}
  },
  readback(row,post,before){
   try{
    verifyCommand(row);
    const {after:wanted}=preimage(row,before),observed=fields(post,kind);
    // Both TMOS 17.5.1.6 VEs document remote-port 514 as the default.
    // list sys syslog remote-servers omits it for this exact single host.
    // Never fill an absent host, replace an explicit port, or infer peers.
    if(kind===logging&&fields(before,kind).get('remote-servers')==='none'&&
       observed.get('remote-servers')==='{ qa_studio { host '+row.value+' } }'){
     observed.set('remote-servers','{ qa_studio { host '+row.value+' remote-port 514 } }');
    }
    return wanted.size===observed.size&&[...wanted].every(([key,v])=>observed.get(key)===v);
   }catch{return false}
  }
 });
}

// These operations only generate commands. No resolver, time server, logger
// or telemetry destination is contacted by the editor or these checks.
export const operations=Object.freeze([
 setting('sys','NTP',ntp,'First time server','time.example.invalid',timeServer,
  'servers replace-all-with { @ }','servers none',['servers','timezone']),
 setting('sys','DNS resolvers',dns,'Replacement resolver IPv4 address','192.0.2.18',unicast,
  'name-servers replace-all-with { @ }',null,['name-servers','search','number-of-dots']),
 setting('sys','Logging',logging,'New qa_studio syslog server IPv4 (port 514)','192.0.2.18',unicast,
  'remote-servers add { qa_studio { host @ remote-port 514 } }','remote-servers delete { qa_studio }',['remote-servers']),
 setting('urldb','Database settings',schedule,'Automatic downloads (true or false)','false',v=>v==='true'||v==='false',
  'status @','status @',['status']),
 setting('analytics','Telemetry export',telemetry,'Approved TCP collector IPv4 (port 514)','192.0.2.18',unicast,
  'offbox-protocol tcp offbox-tcp-addresses replace-all-with { @ } offbox-tcp-port 514',disabled,
  ['offbox-protocol','offbox-tcp-addresses','offbox-tcp-port'])
]);
