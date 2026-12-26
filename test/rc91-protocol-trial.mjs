// Paired forward-only protocol checks. The caller cannot supply command text.
// A discarded transaction cannot establish rollback, traffic or deployment safety.
import {createHash} from 'node:crypto';
import {lstatSync} from 'node:fs';
import {execFile} from 'node:child_process';
import {isDeepStrictEqual} from 'node:util';
import {pairedTransport} from './rc88-singletons.mjs';
import {pairObserver} from './rc88-trial.mjs';
import {aclVectors,aclControlVectors} from '../public/rc91-acl-vectors.mjs';
import {quorumVectors} from '../public/rc91-quorum-vectors.mjs';
import {cookieBatches} from './rc91-cookie-batches.mjs';
import {transportScopes} from './rc91-faststack-scopes.mjs';
import {faststackVectors} from './rc91-faststack-vectors.mjs';
import {fpcustomVectors} from './rc91-fpcustom-vectors.mjs';
import {fpsideVectors} from './rc91-fpside-vectors.mjs';
import {profileOrders} from './rc91-fporder-vectors.mjs';
import {fpmodifyVectors} from './rc91-fpmodify-vectors.mjs';
import {fpcontextVectors} from './rc91-fpcontext-vectors.mjs';
import {fprepairVectors} from './rc91-fprepair-vectors.mjs';
import {gatewayVectors} from './rc91-gateway-vectors.mjs';
import {tlsorderVectors} from './rc91-tlsorder-vectors.mjs';
import {transitionVectors} from './rc91-transition-vectors.mjs';
import {dnatwordsVectors} from './rc91-dnatwords-vectors.mjs';
import {availabilityVectors} from '../public/rc91-availability-vectors.mjs';
import {priorityVectors} from '../public/rc91-priority-vectors.mjs';
import {dnatVectors} from '../public/rc91-dnat-vectors.mjs';
import {backlogVectors} from '../public/rc91-backlog-vectors.mjs';
import {thresholdVectors} from '../public/rc91-threshold-vectors.mjs';
import {dualVectors} from '../public/rc91-dual-vectors.mjs';
import {affinityVectors} from '../public/rc91-affinity-vectors.mjs';
import {autoVectors} from '../public/rc91-auto-vectors.mjs';
import {dual,dualUndo,httpVectors} from '../public/rc91-http-vectors.mjs';
import {restoreVectors} from '../public/rc91-restore-vectors.mjs';
import {editVectors} from '../public/rc91-edit-vectors.mjs';
import {orderVectors} from './rc91-order-vectors.mjs';
import {transientScript} from './rc91-transient-trial.mjs';

const check=ok=>{if(!ok)throw Error('Protocol validation incomplete')};
const hash=data=>createHash('sha256').update(data).digest('hex');
const digest=data=>hash(JSON.stringify(data));
const quote=x=>"'"+x.replaceAll("'","'\\''")+"'";
const templatePin='62aa34d94a4d0d6d84da0cf21689a3d200d041fee10cebf13f91b165b2fc300a';
const vectorPin='4928eb51ed913464413e8c767ed421c3c1dc25243613283eaf93de7007a073cf';

export function protocolVectors(){
 check(arguments.length===0);
 const node='create ltm node /Common/qa_backend_a address 192.0.2.101';
 const pool='create ltm pool /Common/qa_origin members add { /Common/qa_backend_a:8080 { } } monitor /Common/tcp';
 const profiles=[
  ['tcp','tcp','tcp'],
  ['udp','udp','udp'],
  ['tcp-udp','tcp','udp'],
  ['udp-tcp','udp','tcp'],
  ['tcp-mixed','tcp','tcp udp'],
  ['udp-mixed','udp','udp tcp'],
  ['tcp-http','tcp','tcp http'],
  ['udp-http','udp','udp http'],
  ['tcp-client','tcp','tcp clientssl:clientside'],
  ['udp-client','udp','udp clientssl:clientside'],
  ['tcp-server','tcp','tcp serverssl:serverside'],
  ['udp-server','udp','udp serverssl:serverside'],
  ['tcp-reversed-client','tcp','tcp clientssl:serverside'],
  ['tcp-reversed-server','tcp','tcp serverssl:clientside'],
  ['tcp-all-client','tcp','tcp clientssl'],
  ['tcp-all-server','tcp','tcp serverssl'],
  ['tcp-client-only','tcp','tcp:clientside'],
  ['tcp-server-only','tcp','tcp:serverside'],
  ['tcp-http-only','tcp','http'],
  ['tcp-http-client','tcp','tcp http:clientside'],
  ['tcp-dual','tcp','tcp http clientssl:clientside serverssl:serverside']
 ];
 const rows=profiles.map(([id,proto,types])=>{
  const list=types.split(' ').map(t=>{
   const [name,context='all']=t.split(':');
   return '/Common/'+name+' { context '+context+' }';
  }).join(' ');
  const vip='create ltm virtual /Common/qa_vip destination /Common/198.51.100.10:443 ip-protocol '+proto+
   ' pool /Common/qa_origin profiles add { '+list+' }';
  return {id,commands:[node,pool,vip]};
 });
 for(const [id,name,address] of [
  ['member-consistent','qa_backend_a','192.0.2.101'],
  ['member-conflict','qa_backend_a','192.0.2.102'],
  ['member-duplicate','qa_backend_b','192.0.2.101']
 ]){
  rows.push({id,commands:[node,pool.replace('qa_backend_a:8080 { }',name+':8080 { address '+address+' }')]});
 }
 check(rows.length===24&&new Set(rows.map(r=>r.id)).size===24&&new Set(rows.map(r=>digest(r.commands))).size===24);
 check(rows.every(r=>/^[a-z-]+$/.test(r.id)&&r.commands.every(c=>/^create ltm (node|pool|virtual) [a-zA-Z0-9._:/{} -]{1,700}$/.test(c))));
 check(digest(rows)===vectorPin);
 return rows;
}

export function protocolScript(){
 check(arguments.length===0);
 const template=transientScript();
 check(hash(template)===templatePin);
 const begin=template.indexOf('\ntrial '),end=template.lastIndexOf('\nempty\n');
 check(begin>0&&end>begin);
 // Reuse the complete pinned transport, empty-inventory, snapshot and diagnostic
 // guards. Replace only the fixed trial invocations and handle staging errors.
 let script=template.slice(0,begin)+'\n'+protocolVectors().map(({id,commands})=>
  'trial '+id+' '+commands.map(quote).join(' ')).join('\n')+template.slice(end);
 const once=(before,after)=>{
  check(script.split(before).length===2);
  script=script.replace(before,()=>after);
 };
 // An unexpected response with a confirmed batch prompt is inconclusive.
 // Stop sending commands immediately and never submit a partial transaction.
 once('    for cmd in "$@"; do','    local staged=0\n    for cmd in "$@"; do');
 const stage=script.slice(script.indexOf('      send_line "$cmd"'),script.indexOf("    send_line 'submit cli transaction"));
 check(stage.startsWith('      send_line "$cmd"')&&stage.endsWith('    done\n'));
 once(stage,`      send_line "$cmd" && read_prompt && [[ "$prompt" = *"[batch mode]$normal" ]] || exit 1
      if [[ "$prompt" != $'Command added to the current transaction\\r\\n'"[batch mode]$normal" ]]; then
        decision=INCONCLUSIVE
        break
      fi
      staged=1
    done
    if [[ "$decision" = CLEAN ]]; then
`);
 once("    fi\n    send_line 'delete cli transaction'", "    fi\n    fi\n    send_line 'delete cli transaction'");
 // The first command may never have been queued. In this one case deletion
 // can return directly to the normal prompt without asking for confirmation.
 once('      prompt+=$tail',`      prompt+=$tail
      if [[ -n "\${1:-}" && "$prompt" = "$1" ]]; then return 0; fi`);
 const discard=script.slice(script.indexOf('    IFS= read -r -u "$reader" -t 5 -N "${#question}"'),
  script.indexOf('  send_line quit'));
 check(discard.startsWith('    IFS= read')&&discard.includes('echo RESULT'));
 once(discard,`    read_prompt "$question" || exit 1
    if [[ "$prompt" = "$question" ]]; then
      sleep 0.1 && printf y >&"$writer" &&
        IFS= read -r -u "$reader" -t 4 -n 3 line && [[ "$line" = $'y\\r' ]] || exit 1
      read_prompt || exit 1
    elif [[ "$decision" != INCONCLUSIVE || "$staged" != 0 ]]; then exit 1; fi
  else
    read_prompt || exit 1
  fi
  [[ "$prompt" = "$normal" ]] || exit 1
`);
 return script;
}

// Same pinned transport and empty-inventory guard. Only these reviewed
// in-batch creates and deletes are eligible. No supplied command text.
const orderPin='82bf31dd0c35f09be0682f1d6fcd28725bedfeac12c61c3c864da4d19a259d5e';
const aclPin='7b7762ac222c97b88c0b137571bc641da8b0b4afa9f6fbb772fdb77c00dd2193';
const editPin='41d33daecd397c1707f54b79ad408790f827ed1247bc543e58dd99bb436d4704';
const quorumPin='04f2f3ef1bdfb6a258df5c851d218c3cb0337aa317ab2ce2f0bc5268dee14a7f';
const gatewayPin='3b8ccd2f7d685ba6ba88b67d25a35c5cadd59dd98c16d0044ee57472092102bb';
const tlsorderPin='db75e98fc4163a1d22dce2803d58d44415376c5cff67afd918213cee7f55ecd4';
const transitionPin='39a3aa6a2a3e5ab8ee3decd2ab470251b2016fd314bc34cc452f5c1a62cf586c';
const dnatwordsPin='05dbaaa49d7f285dd765e103206fc057fbf45fc4f899f9ffa5e3ad62c0f416b1';
const availabilityPin='e90e079e47d92e1b538066bab202332db083212fc5b3a7c5339136b273192e12';
const priorityeditPin='256a7b2703af717a3cca507cbf4e923d97a71b27aaee8b278fded04d96b8fffb';
const dnatPin='a41021df33fab791f6bbc10a6abdf8b481d12643107c3b7c04566710c0b04d60';
const backlogPin='277fb55e662d7c0a9181347a6047a3e773f79f1b1f64d69db2d0df49607d3bed';
const thresholdPin='5aade9481077a1664987643c87f6354641c8c6f74f18feba9b6250a263c1a6ee';
const restorePin='6782b0b2469a31812bc5d715fdc7165b91519251f1acb7e97f5b14fc4c3b8967';
// Exact two-VLAN HTTP fixture, prefixes, omission probes and negative controls.
// A delete must match an earlier create in the very same discarded batch.
const httpPin='b21809a00fa27376c57449e62d8e762d7b4736c7566dd942e41b99c8e29c9d64';
const autoPin='914249fcce6f512fec53088ffbe2b1abd133bad9a9be544a8304340724822975';
const dualPin='ac3882aaf3314eaea82ca7ddeda3be8740dee39294a421dfcfecf805aa6129ce';
const affinityPin='26d0112916f4ccfd884154b843359b646caa6d722ef67c5c9c6744478a88d3ce';
function reviewedHttp(mode='http'){
 const spec=new Map([['http',[httpVectors,40,httpPin]],['auto',[autoVectors,28,autoPin]],['dual',[dualVectors,44,dualPin]],['affinity',[affinityVectors,40,affinityPin]]]);
 const [make,count,pin]=spec.get(mode);
 const rows=make();
 check(rows.length===count&&digest(rows)===pin);
 check(digest([dual,dualUndo])==='421161c7b732efc459d71ee0ef3356c44b7049f6455d45a91f98bff7ea0e2b31');
 if(mode==='http')check(isDeepStrictEqual(rows[0],{id:'forward',commands:dual}));
 if(mode==='http')check(isDeepStrictEqual(rows[1],{id:'combined',commands:[...dual,...dualUndo]}));
 for(const {id,commands} of rows){
  check(/^[a-z-]+$/.test(id)&&commands.length>=1&&commands.length<=16);
  const created=new Set();
  for(const command of commands){
   const m=/^(create|delete) ((?:ltm (?:virtual|node|pool)|net (?:vlan|self)) \/Common\/qa_[a-z_]+)(?: [a-zA-Z0-9._:/{} -]{1,700})?$/.exec(command);
   check(m);
   if(m[1]==='create'){
    check(!created.has(m[2]));
    created.add(m[2]);
   }else check(command==='delete '+m[2]&&created.delete(m[2]));
  }
 }
 return rows;
}
export function quorumScript(){
 check(arguments.length===0);
 return aclDiagnostics(scopedScript(false,'quorum'));
}
export function confirmQuorum(stdout,snapshot){
 return parseRows(stdout,snapshot,reviewedEdits('quorum'),true);
}
export function gatewayScript(){
 check(arguments.length===0);
 return aclDiagnostics(scopedScript(false,'gateway'));
}
export function confirmGateway(stdout,snapshot){
 return parseRows(stdout,snapshot,reviewedGateway(),true);
}
export function tlsorderScript(){
 check(arguments.length===0);
 return aclDiagnostics(scopedScript(false,'tlsorder'));
}
export function confirmTlsorder(stdout,snapshot){
 return parseRows(stdout,snapshot,reviewedTlsOrder(),true);
}
export function transitionScript(){
 check(arguments.length===0);
 return aclDiagnostics(scopedScript(false,'transition'));
}
export function confirmTransition(stdout,snapshot){
 return parseRows(stdout,snapshot,reviewedEdits('transition'),true);
}
export function dnatwordsScript(){
 check(arguments.length===0);
 return aclDiagnostics(scopedScript(false,'dnatwords'));
}
export function confirmDnatwords(stdout,snapshot){
 return parseRows(stdout,snapshot,reviewedEdits('dnatwords'),true);
}
export function availabilityScript(){
 check(arguments.length===0);
 return aclDiagnostics(scopedScript(false,'availability'));
}
export function confirmAvailability(stdout,snapshot){
 return parseRows(stdout,snapshot,reviewedEdits('availability'),true);
}
export function priorityeditScript(){
 check(arguments.length===0);
 return aclDiagnostics(scopedScript(false,'priorityedit'));
}
export function confirmPriorityedit(stdout,snapshot){
 return parseRows(stdout,snapshot,reviewedEdits('priorityedit'),true);
}
export function dnatScript(){
 check(arguments.length===0);
 return aclDiagnostics(scopedScript(false,'dnat'));
}
export function confirmDnat(stdout,snapshot){
 return parseRows(stdout,snapshot,reviewedEdits('dnat'),true);
}
export function backlogScript(){
 check(arguments.length===0);
 return aclDiagnostics(scopedScript(false,'backlog'));
}
export function confirmBacklog(stdout,snapshot){
 return parseRows(stdout,snapshot,reviewedEdits('backlog'),true);
}
export function thresholdScript(){
 check(arguments.length===0);
 return aclDiagnostics(scopedScript(false,'threshold'));
}
export function confirmThreshold(stdout,snapshot){
 return parseRows(stdout,snapshot,reviewedEdits('threshold'),true);
}
export function dualScript(){
 check(arguments.length===0);
 return aclDiagnostics(scopedScript(false,'dual'));
}
export function confirmDual(stdout,snapshot){
 return parseRows(stdout,snapshot,reviewedHttp('dual'),true);
}
export function affinityScript(){
 check(arguments.length===0);
 return aclDiagnostics(scopedScript(false,'affinity'));
}
export function confirmAffinity(stdout,snapshot){
 return parseRows(stdout,snapshot,reviewedHttp('affinity'),true);
}
export function autoScript(){
 check(arguments.length===0);
 return aclDiagnostics(scopedScript(false,'auto'));
}
export function confirmAuto(stdout,snapshot){
 return parseRows(stdout,snapshot,reviewedHttp('auto'),true);
}
export function httpScript(){
 check(arguments.length===0);
 return aclDiagnostics(scopedScript(false,'http'));
}
export function confirmHttp(stdout,snapshot){
 return parseRows(stdout,snapshot,reviewedHttp(),true);
}
function reviewedPriority(availability=false){
 const rows=availability?availabilityVectors():priorityVectors();
 check(rows.length===(availability?52:56)&&digest(rows)===(availability?availabilityPin:priorityeditPin));
 for(const {id,commands} of rows){
  check((availability?/^(four|six)-[a-z-]+$/:/^(four|six)-(http|tls)-[a-z-]+$/).test(id)&&commands.length>=8&&commands.length<=10);
  const names=['net vlan qa_client','net vlan qa_server','net self qa_front','net self qa_back',
   'ltm node qa_backend_a','ltm node qa_backend_b','ltm pool qa_origin','ltm virtual qa_vip'];
  commands.forEach((c,i)=>{
   check(/^[A-Za-z0-9_./:{} -]{1,700}$/.test(c));
   if(i<8)check(c.startsWith('create '+names[i].replace(' qa_', ' /Common/qa_')+' '));
   else check(c.startsWith('modify ltm pool /Common/qa_origin ')||
    availability&&/^modify ltm node \/Common\/qa_backend_(a|b|missing) (session|state) /.test(c));
  });
 }
 return rows;
}
function reviewedEdits(supplement=false){
 if(supplement==='availability')return reviewedPriority(true);
 if(supplement==='priorityedit')return reviewedPriority();
 const rows=supplement==='transition'?transitionVectors():supplement==='dnatwords'?dnatwordsVectors():supplement==='dnat'?dnatVectors():supplement==='backlog'?backlogVectors():supplement==='threshold'?thresholdVectors():supplement==='quorum'?quorumVectors():supplement?restoreVectors():editVectors();
 check(rows.length===(supplement==='transition'?26:supplement==='dnatwords'?30:supplement==='dnat'?48:supplement==='backlog'?37:supplement==='threshold'?16:supplement==='quorum'?29:supplement?16:44)&&digest(rows)===(supplement==='transition'?transitionPin:supplement==='dnatwords'?dnatwordsPin:supplement==='dnat'?dnatPin:supplement==='backlog'?backlogPin:supplement==='threshold'?thresholdPin:supplement==='quorum'?quorumPin:supplement?restorePin:editPin));
 for(const {id,commands} of rows){
  const created=new Set();
  check(/^[a-z-]+$/.test(id)&&commands.length>=4&&commands.length<=10);
  for(const command of commands){
   const m=/^(create|modify|delete) (ltm (?:virtual|pool|node) \/Common\/qa_[a-z_]+)(?: [a-zA-Z0-9._:/{} -]{1,700})?$/.exec(command);
   check(m);
   if(m[1]==='create'){
    check(!created.has(m[2]));
    created.add(m[2]);
   }else if(m[1]==='modify')check(created.has(m[2]));
   else check(command==='delete '+m[2]&&created.delete(m[2]));
  }
 }
 return rows;
}
export function restoreScript(){
 check(arguments.length===0);
 return aclDiagnostics(scopedScript(false,'restore'));
}
export function confirmRestore(stdout,snapshot){
 return parseRows(stdout,snapshot,reviewedEdits(true),true);
}
export function editScript(){
 check(arguments.length===0);
 return aclDiagnostics(scopedScript(false,'edit'));
}
export function confirmEdit(stdout,snapshot){
 return parseRows(stdout,snapshot,reviewedEdits(),true);
}
const stackPins={
 fpcookie:[28,'fbacda0284e64614facb97dc7c52b86db5009e449485e1d88647390bfd6d3e84'],
 fpcustom:[24,'355d0a8f9628a215d10b890f50dded2bfb5b8fce715e447f052072088b1e17c0'],
 fpside:[60,'234d8764d8d571cb09b19168250d3e26cd4d642d8e853b09130387d7fb1e6b5d'],
 fporder:[48,'b0010f27d061be253c8b61b1c7001ba924aa592bb18c0472bc2d5e6c57c333af'],
 fptcp:[48,'4f61d05b545556755a29d08343dd198c9a92087913d58dce930bcdf1d137ee78'],
 fpone:[56,'963f6c23a3c859c474a747e4bacb0b96367e2752a9027311afbe5e066abd2e7e'],
 fpmodify:[29,'adfc3d9f508b2a88ed77d0b0e900c3e6151848cf654e5cb57ed2a70edfa6583f'],
 fpcontext:[27,'84cf9c5c763e79125ce9dfc8c6fedc82536f2c4a6d230a8aa8ec1403ecb2860f'],
 fprepair:[28,'374c53d4c81e5700f60ee2f9d7ed12a9be0d52428a41220e36d0ff03ec180c9f'],
 fpclear:[37,'fa62848ef85dfbf6def5e2c289b996a23c22c2b229b142d4d0a988d9b3941c51'],
 fpterminating:[45,'f93877692250b7b3d1dafac6610e675c6dd1a73a4b2237beeaccd4aab91a9961'],
 fpbridge:[45,'b5c10824ef7b1d8d5d8e5b6bf136cbe3a861bb06bb8b8cbea2f6cef5e801ea30'],
 fporigin:[37,'0ab691a7a033663f80e91f38ee2c715af6c419de990daeac7f44f26ee12fb3b3']
};
function reviewedFaststack(key){
 check(transportScopes.includes(key));
 const [total,pin]=stackPins[key];
 if(key==='fpcookie'){
  const rows=cookieBatches();
  check(rows.length===total&&digest(rows)===pin);
  check(digest([rows[0].commands,dualUndo])==='a0514eb75994483495cb747c3abaa8cf444a0910e2995b6c45a671c2fce76a94');
  for(const {id,commands} of rows){
   if(['profile','rename','rename-restore','rename-wrong'].includes(id)){
    check(commands.length===(id==='profile'?1:id==='rename'?2:3));
    check(commands[0]==='create ltm persistence cookie /Common/qa_browser defaults-from /Common/cookie method hash cookie-name ShopRoute hash-offset 1 hash-length 8');
    if(commands.length>1)check(commands[1]==='modify ltm persistence cookie /Common/qa_browser cookie-name ShopBackup hash-offset 2 hash-length 12');
    if(commands.length===3)check(commands[2]==='modify ltm persistence cookie /Common/qa_browser cookie-name ShopRoute hash-offset '+(id==='rename-wrong'?3:1)+' hash-length 8');
    continue;
   }
   check(/^(http|https)(-[a-z-]+)?$/.test(id)&&[8,9,16].includes(commands.length));
   check(isDeepStrictEqual(commands.slice(0,7),dual.slice(0,7)));
   check(isDeepStrictEqual(commands.slice(8+(commands.length===9?1:0)),id.endsWith('-combined')?dualUndo:[]));
   const v=commands[commands.length===9?8:7];
   check(/^create ltm virtual \/Common\/qa_vip [a-zA-Z0-9._:/{} -]{1,700}$/.test(v));
   if(commands.length===9){
    check(/^create ltm persistence cookie \/Common\/qa_browser defaults-from \/Common\/cookie method (insert|rewrite|passive|hash) cookie-name ShopRoute( mirror enabled| secure enabled httponly enabled)?$/.test(commands[7]));
    check(v.includes('persist replace-all-with { /Common/qa_browser { default yes } }'));
   }
  }
  return rows;
 }
 if(key==='fpcustom'){
  const rows=fpcustomVectors();
  check(rows.length===total&&digest(rows)===pin);
  for(const {id,commands} of rows){
   const owner='/Common/qa_'+id.split('-')[0]+'_';
   check(['node','pool','virtual'].every((kind,i)=>commands[i].startsWith('create ltm '+kind+' '+owner)));
  }
  return checkProfileBatches(rows,/^(shop|reports)-[thcs]{4}-(implicit|explicit)$/,3,3);
 }
 if(['fporder','fptcp','fpone','fpside'].includes(key)){
  const rows=key==='fpside'?fpsideVectors():profileOrders(key);
  check(rows.length===total&&digest(rows)===pin);
  const original=reviewedFaststack('fpcontext')[0].commands;
  for(const {commands} of rows){
   check(isDeepStrictEqual(commands.slice(0,2),original.slice(0,2)));
   check(commands[2].startsWith(original[2].split(' profiles add ')[0]+' profiles add { '));
   check(commands[2].endsWith(' } source-address-translation { type automap }'));
  }
  if(key==='fpside')return checkProfileBatches(rows,/^(client|server|cs|sc)(-(front|back|all|bare|empty)){1,2}$/,3,3);
  return checkProfileBatches(rows,/^[thcs]{2,4}-(all|http|tcp|both)$/,3,3);
 }
 if(key==='fpmodify'){
  const rows=fpmodifyVectors();
  check(rows.length===total&&digest(rows)===pin);
  const starts=reviewedFaststack('fpcontext').filter(r=>r.id.startsWith('bridge-')).map(r=>r.commands);
  const edits=new Set(starts.map(commands=>{
   const profiles=commands[2].split(' profiles add ')[1].split(' source-address-translation ')[0];
   return 'modify ltm virtual /Common/qa_ctl_vip profiles replace-all-with '+profiles;
  }));
  edits.add('modify ltm virtual /Common/qa_ctl_vip pool /Common/qa_ctl_pool');
  const cleanup=['delete ltm virtual /Common/qa_ctl_vip','delete ltm pool /Common/qa_ctl_pool','delete ltm node /Common/qa_ctl_node'];
  for(const {id,commands} of rows){
   check(/^[a-z-]+$/.test(id)&&commands.length>=3&&commands.length<=7);
   check(starts.some(group=>isDeepStrictEqual(commands.slice(0,3),group)));
   const remove=id.endsWith('-teardown');
   if(remove)check(isDeepStrictEqual(commands.slice(-3),cleanup));
   check(commands.slice(3,remove?-3:undefined).every(cmd=>edits.has(cmd)));
  }
  return rows;
 }
 if(key==='fpcontext'){
  const rows=fpcontextVectors();
  check(rows.length===total&&digest(rows)===pin);
  return checkProfileBatches(rows,/^(bridge|cookie|plain)-(all|empty|bare)-(all|empty|bare)$/,3,4);
 }
 if(key==='fprepair'){
  const rows=fprepairVectors();
  check(rows.length===total&&digest(rows)===pin);
  const original=faststackVectors().find(v=>v.id==='bridge-fp-tcp-htwo').commands;
  for(const {id,commands} of rows){
   check(/^[a-z-]+$/.test(id)&&commands.length>=4&&commands.length<=8);
   check(isDeepStrictEqual(commands.slice(0,3),original.slice(0,3)));
   check(commands[3].startsWith(original[3].split(' profiles add ')[0]+' profiles add '));
   check(/^[a-zA-Z0-9._:/{} -]{1,700}$/.test(commands[3]));
   const created=new Set(['virtual /Common/qa_fp_vip','pool /Common/qa_fp_pool',
    'node /Common/qa_fp_node','profile client-ssl /Common/qa_fp_client']);
   for(const cmd of commands.slice(4)){
    if(cmd.startsWith('delete ltm '))check(created.delete(cmd.slice('delete ltm '.length)));
    else check(created.has('virtual /Common/qa_fp_vip')&&
     /^modify ltm virtual \/Common\/qa_fp_vip profiles replace-all-with \{ [a-zA-Z0-9._:/{} -]{1,550} \}$/.test(cmd));
   }
  }
  return rows;
 }
 const vectors=faststackVectors().filter(v=>'fp'+v.group===key);
 check(vectors.length===total&&digest(vectors)===pin);
 return checkProfileBatches(vectors,/^(clear|terminating|bridge|origin)-[a-z-]+$/,3,4);
}
function reviewedGateway(){
 const vectors=gatewayVectors();
 check(digest(vectors)===gatewayPin&&vectors.length===41);
 return checkProfileBatches(vectors,/^(clear|bridge|undo)-[a-z-]+$/,3,8);
}
function reviewedTlsOrder(){
 const vectors=tlsorderVectors();
 check(digest(vectors)===tlsorderPin&&vectors.length===28);
 return checkProfileBatches(vectors,/^(client|server)-[a-z-]+$/,6,12);
}
function checkProfileBatches(vectors,pattern,min,max){
 for(const {id,commands} of vectors){
  check(pattern.test(id)&&commands.length>=min&&commands.length<=max);
  const created=new Set();
  for(const cmd of commands){
   const m=/^(create|delete) (ltm (?:virtual|node|pool|profile (?:client|server)-ssl) \/Common\/qa_[a-z_]+)(?: [a-zA-Z0-9._:/{} -]{1,700})?$/.exec(cmd);
   check(m);
   if(m[1]==='create'){
    check(!created.has(m[2]));
    created.add(m[2]);
   }else check(cmd==='delete '+m[2]&&created.delete(m[2]));
  }
 }
 return vectors;
}
function reviewedOrders(acl=false){
 const vectors=acl?[...aclVectors(),...aclControlVectors()]:orderVectors();
 check(digest(vectors)===(acl?aclPin:orderPin)&&vectors.length===(acl?40:20));
 for(const {id,commands} of vectors){
  check(/^[a-z-]+$/.test(id)&&commands.length<=16);
  const created=new Set();
  for(const cmd of commands){
   const m=/^(create|delete) ((?:ltm (?:virtual|node|pool|profile server-ssl)|net vlan|security firewall (?:address-list|rule-list|policy)) \/Common\/qa_[a-z_]+)(?: [a-zA-Z0-9._:/{} -]{1,700})?$/.exec(cmd);
   check(m);
   if(m[1]==='create'){
    check(!created.has(m[2]));
    created.add(m[2]);
   }else check(cmd==='delete '+m[2]&&created.delete(m[2]));
  }
 }
 return vectors;
}
export function orderScript(){
 check(arguments.length===0);
 return scopedScript(false);
}
export function aclScript(){
 check(arguments.length===0);
 return aclDiagnostics(scopedScript(true));
}
// The initial trial stopped on an unfamiliar PTY response. Preserve the
// exact clean echo requirements. Never submit after a failed staging step.
// Only the phase, position and a fixed diagnostic category can leave the VE.
function aclDiagnostics(script){
 function once(needle,after){
  check(script.split(needle).length===2);
  script=script.replace(needle,()=>after);
 }
 once('    local staged=0',`    local staged=0 position=0 reason=''
    describe(){
      local reply=\${prompt%"[batch mode]$normal"}
      case "$reply" in
        *[Ww]arning*) reason=WARNING ;;
        *[Nn]ot\\ provisioned*|*[Mm]ust\\ be\\ provisioned*|*[Nn]ot\\ licensed*) reason=UNAVAILABLE ;;
        *[Ss]yntax\\ [Ee]rror*)
          case "$reply" in
            *address-list*) reason=SYNTAX_ADDRESS ;;
            *rule-list*) reason=SYNTAX_RULE ;;
            *policy*) reason=SYNTAX_POLICY ;;
            *firewall*) reason=SYNTAX_FIREWALL ;;
            *) reason=SYNTAX ;;
          esac ;;
        *[Aa]mbiguous*) reason=AMBIGUOUS ;;
        *[Ee]rror*) reason=ERROR ;;
        *) reason=UNKNOWN ;;
      esac
    }`);
 once('      send_line "$cmd"', '      position=$((position+1))\n      send_line "$cmd"');
 once('        decision=INCONCLUSIVE\n        break','        describe\n        decision=INCONCLUSIVE\n        break');
 once('      decision=INCONCLUSIVE\n      # TMOS', '      describe\n      position=0\n      decision=INCONCLUSIVE\n      # TMOS');
 once('  echo "$decision"',`  if [[ "$decision" = INCONCLUSIVE ]]; then
    echo "DETAIL $position $reason"
  else
    echo "$decision"
  fi`);
 once(' elif [[ "$outcome" = INCONCLUSIVE ]]; then\n  echo "INCONCLUSIVE $id"',` elif [[ "$outcome" = "DETAIL "* ]]; then
  echo "DETAIL $id \${outcome#DETAIL }"`);
 once('   END { if(!NR || used) exit 1 }',`   /qa_/ { used=1 }
   END { if(!NR || used) exit 1 }`);
 return script;
}
function scopedScript(acl,edit=false){
 const script=protocolScript();
 check(hash(script)==='4ad6776fe18e66193ebf66ab3bf477d1c5c47f1ca9e3ee9fd0a7a4a313842392');
 const start=script.indexOf('\ntrial '),end=script.lastIndexOf('\nempty\n');
 check(start>0&&end>start);
 return script.slice(0,start)+'\n'+(transportScopes.includes(edit)?reviewedFaststack(edit):edit==='gateway'?reviewedGateway():edit==='tlsorder'?reviewedTlsOrder():['auto','http','affinity','dual'].includes(edit)?reviewedHttp(edit):edit?reviewedEdits(edit==='transition'?'transition':edit==='dnatwords'?'dnatwords':edit==='availability'?'availability':edit==='priorityedit'?'priorityedit':edit==='dnat'?'dnat':edit==='backlog'?'backlog':edit==='threshold'?'threshold':edit==='quorum'?'quorum':edit==='restore'):reviewedOrders(acl)).map(({id,commands})=>
  'trial '+id+' '+commands.map(quote).join(' ')).join('\n')+script.slice(end);
}

const detailPattern=/^(?:0|[1-9]|1[0-6]):(?:SYNTAX(?:_ADDRESS|_RULE|_POLICY|_FIREWALL)?|WARNING|UNAVAILABLE|AMBIGUOUS|ERROR|UNKNOWN)$/;
function checkedRow(id,row,limit=0){
 check(Array.isArray(row)&&row.length===3&&row[0]===id);
 const [,outcome,code]=row;
 check((limit>0&&outcome==='UNCLASSIFIED'&&typeof code==='string'&&detailPattern.test(code)&&Number(code.split(':')[0])<=limit)||
  (['ACCEPTED','INCONCLUSIVE'].includes(outcome)&&code===null)||
  (outcome==='MCPD_REJECTED'&&typeof code==='string'&&/^01[0-9a-f]{6}:3$/.test(code)));
 return row;
}
export function confirmProtocol(stdout,snapshot){return parseRows(stdout,snapshot,protocolVectors())}
export function confirmOrder(stdout,snapshot){return parseRows(stdout,snapshot,reviewedOrders())}
export function confirmAcl(stdout,snapshot){return parseRows(stdout,snapshot,reviewedOrders(true),true)}
function parseRows(stdout,snapshot,vectors,acl=false){
 check(typeof snapshot==='string'&&/^17\.5\.1\.6 0\.0\.25 nominal Standalone( [a-f0-9]{64}){3}$/.test(snapshot));
 check(typeof stdout==='string'&&stdout.length<=8192);
 const lines=stdout.split('\n');
 check(lines.shift()==='PTY '+snapshot);
 const rows=vectors.map(({id,commands})=>{
  const line=lines.shift();
  if(acl&&line?.startsWith('DETAIL '+id+' ')){
   const detail=/^DETAIL [a-z-]+ ([0-9]{1,2}) ([A-Z_]+)$/.exec(line);
   check(detail);
   return checkedRow(id,[id,'UNCLASSIFIED',detail[1]+':'+detail[2]],commands.length);
  }
  if(line==='DISCARDED '+id)return [id,'ACCEPTED',null];
  if(line==='INCONCLUSIVE '+id)return [id,'INCONCLUSIVE',null];
  const match=/^REJECTED ([a-z-]+) (01[0-9a-fA-F]{6}:3)$/.exec(line);
  check(match&&match[1]===id);
  return checkedRow(id,[id,'MCPD_REJECTED',match[2].toLowerCase()]);
 });
 check(lines.join('\n')==='UNCHANGED\n');
 return rows;
}

const fixed=Object.freeze({result:'OBSERVED',purpose:'protocol-discard',status:'HOLD',version:'17.5.1.6',build:'0.0.25',
 vectorDigest:vectorPin,perProfile:24,validationOnly:true,unchanged:true,quarantines:2,rollbackVerified:false,
 serviceRecoveryVerified:false,historicalRecoveryVerified:false,exclusiveWriterProven:false,
 reentryAuthorized:false,deploymentEnabled:false});
const profiles=['asm,ltm','apm,ltm'];
const orderFixed=Object.freeze({...fixed,purpose:'order-discard',vectorDigest:orderPin,perProfile:20});
export function checkProtocolReceipt(receipt){return validateReceipt(receipt,fixed,protocolVectors())}
const restoreFixed=Object.freeze({...fixed,purpose:'restore-discard',vectorDigest:restorePin,perProfile:16});
export function checkRestoreReceipt(receipt){return validateReceipt(receipt,restoreFixed,reviewedEdits(true))}
const quorumFixed=Object.freeze({...fixed,purpose:'quorum-discard',vectorDigest:quorumPin,perProfile:29});
export function checkQuorumReceipt(receipt){return validateReceipt(receipt,quorumFixed,reviewedEdits('quorum'))}
const stackFixed=new Map(transportScopes.map(key=>{
 const [perProfile,vectorDigest]=stackPins[key];
 return [key,Object.freeze({...fixed,purpose:key+'-discard',vectorDigest,perProfile})];
}));
export function faststackScript(key){
 check(arguments.length===1&&stackFixed.has(key));
 return aclDiagnostics(scopedScript(false,key));
}
export function checkFaststackReceipt(key,receipt){
 check(arguments.length===2&&stackFixed.has(key));
 return validateReceipt(receipt,stackFixed.get(key),reviewedFaststack(key));
}
export async function faststackTrial(key,host,pins,sockets,anchor,args){
 check(arguments.length===6&&stackFixed.has(key));
 const rows=reviewedFaststack(key);
 return pairedTrial(host,pins,sockets,anchor,args,faststackScript(key),stackFixed.get(key),
  (stdout,snapshot)=>parseRows(stdout,snapshot,rows,true),
  receipt=>checkFaststackReceipt(key,receipt),'rc91/'+key);
}
const gatewayFixed=Object.freeze({...fixed,purpose:'gateway-discard',vectorDigest:gatewayPin,perProfile:41});
export function checkGatewayReceipt(receipt){return validateReceipt(receipt,gatewayFixed,reviewedGateway())}
const tlsorderFixed=Object.freeze({...fixed,purpose:'tlsorder-discard',vectorDigest:tlsorderPin,perProfile:28});
export function checkTlsorderReceipt(receipt){return validateReceipt(receipt,tlsorderFixed,reviewedTlsOrder())}
const transitionFixed=Object.freeze({...fixed,purpose:'transition-discard',vectorDigest:transitionPin,perProfile:26});
export function checkTransitionReceipt(receipt){return validateReceipt(receipt,transitionFixed,reviewedEdits('transition'))}
const dnatwordsFixed=Object.freeze({...fixed,purpose:'dnatwords-discard',vectorDigest:dnatwordsPin,perProfile:30});
export function checkDnatwordsReceipt(receipt){return validateReceipt(receipt,dnatwordsFixed,reviewedEdits('dnatwords'))}
const availabilityFixed=Object.freeze({...fixed,purpose:'availability-discard',vectorDigest:availabilityPin,perProfile:52});
export function checkAvailabilityReceipt(receipt){return validateReceipt(receipt,availabilityFixed,reviewedEdits('availability'))}
const priorityeditFixed=Object.freeze({...fixed,purpose:'priorityedit-discard',vectorDigest:priorityeditPin,perProfile:56});
export function checkPriorityeditReceipt(receipt){return validateReceipt(receipt,priorityeditFixed,reviewedEdits('priorityedit'))}
const dnatFixed=Object.freeze({...fixed,purpose:'dnat-discard',vectorDigest:dnatPin,perProfile:48});
export function checkDnatReceipt(receipt){return validateReceipt(receipt,dnatFixed,reviewedEdits('dnat'))}
const backlogFixed=Object.freeze({...fixed,purpose:'backlog-discard',vectorDigest:backlogPin,perProfile:37});
export function checkBacklogReceipt(receipt){return validateReceipt(receipt,backlogFixed,reviewedEdits('backlog'))}
const thresholdFixed=Object.freeze({...fixed,purpose:'threshold-discard',vectorDigest:thresholdPin,perProfile:16});
export function checkThresholdReceipt(receipt){return validateReceipt(receipt,thresholdFixed,reviewedEdits('threshold'))}
const dualFixed=Object.freeze({...fixed,purpose:'dual-discard',vectorDigest:dualPin,perProfile:44});
export function checkDualReceipt(receipt){return validateReceipt(receipt,dualFixed,reviewedHttp('dual'))}
const affinityFixed=Object.freeze({...fixed,purpose:'affinity-discard',vectorDigest:affinityPin,perProfile:40});
export function checkAffinityReceipt(receipt){return validateReceipt(receipt,affinityFixed,reviewedHttp('affinity'))}
const autoFixed=Object.freeze({...fixed,purpose:'auto-discard',vectorDigest:autoPin,perProfile:28});
export function checkAutoReceipt(receipt){return validateReceipt(receipt,autoFixed,reviewedHttp('auto'))}
const httpFixed=Object.freeze({...fixed,purpose:'http-discard',vectorDigest:httpPin,perProfile:40});
export function checkHttpReceipt(receipt){return validateReceipt(receipt,httpFixed,reviewedHttp())}
const editFixed=Object.freeze({...fixed,purpose:'edit-discard',vectorDigest:editPin,perProfile:44});
export function checkEditReceipt(receipt){return validateReceipt(receipt,editFixed,reviewedEdits())}
const aclFixed=Object.freeze({...fixed,purpose:'acl-discard',vectorDigest:aclPin,perProfile:40});
export function checkAclReceipt(receipt){return validateReceipt(receipt,aclFixed,reviewedOrders(true))}
export function checkOrderReceipt(receipt){return validateReceipt(receipt,orderFixed,reviewedOrders())}
// No user commands. Whole-service warning and correction batches come
// exclusively from the pinned merge corpus. Every removal follows its own
// in-batch creates. It cannot recover a committed service.
const monitorGroups=['monitorwarn','monitorfix'];
async function reviewedMonitors(key){
 check(monitorGroups.includes(key));
 const {monitorVectors}=await import('./rc91-monitor-vectors.mjs');
 const all=await monitorVectors();
 check(digest(all)==='cd99d0d2791f114f05ce377ed36afd69538e2e7245604b5594edff51dd359cd8');
 const vectors=all.filter(({id})=>id.includes('-corrected')===(key==='monitorfix'));
 check(vectors.length===38);
 const scope=Object.freeze({...fixed,purpose:key+'-discard',vectorDigest:digest(vectors),perProfile:vectors.length});
 return {scope,vectors};
}
function buildMonitorScript(vectors){
 const script=protocolScript();
 check(hash(script)==='4ad6776fe18e66193ebf66ab3bf477d1c5c47f1ca9e3ee9fd0a7a4a313842392');
 const start=script.indexOf('\ntrial '),end=script.lastIndexOf('\nempty\n');
 check(start>0&&end>start);
 const guarded=aclDiagnostics(script.slice(0,start)+'\n'+vectors.map(({id,commands})=>
  'trial '+id+' '+commands.map(quote).join(' ')).join('\n')+script.slice(end));
 const marker='/qa_/ { used=1 }';
 check(guarded.split(marker).length===2);
 return guarded.replace(marker,'/(qa|vx|shopwest|health91|inspect91)_/ { used=1 }');
}
export async function monitorScript(key){
 check(arguments.length===1);
 return buildMonitorScript((await reviewedMonitors(key)).vectors);
}
export async function checkMonitorReceipt(key,receipt){
 check(arguments.length===2);
 const {scope,vectors}=await reviewedMonitors(key);
 return validateReceipt(receipt,scope,vectors,true);
}
export async function monitorTrial(key,host,pins,sockets,anchor,args){
 check(arguments.length===6);
 const {scope,vectors}=await reviewedMonitors(key);
 return pairedTrial(host,pins,sockets,anchor,args,buildMonitorScript(vectors),scope,
  (output,snapshot)=>parseRows(output,snapshot,vectors,true),r=>validateReceipt(r,scope,vectors,true),'rc91/'+key);
}

function validateReceipt(receipt,scope,vectors,monitor=false){
 const {started,finished,evidence,reports}=receipt;
 check(Number.isSafeInteger(started)&&Number.isSafeInteger(finished)&&started>0&&
  started<finished&&finished<=Date.now()&&finished-started<=1800000);
 check(typeof evidence==='string'&&/^[a-f0-9]{64}$/.test(evidence)&&evidence!==scope.vectorDigest);
 check(Array.isArray(reports)&&reports.length===2);
 for(const rows of reports){
  check(Array.isArray(rows)&&rows.length===vectors.length);
  vectors.forEach(({id,commands},i)=>checkedRow(id,rows[i],monitor||[aclFixed,editFixed,restoreFixed,httpFixed,autoFixed,affinityFixed,dualFixed,quorumFixed,thresholdFixed,dnatwordsFixed,availabilityFixed,priorityeditFixed,dnatFixed,backlogFixed,...stackFixed.values(),gatewayFixed,tlsorderFixed,transitionFixed].includes(scope)?commands.length:0));
 }
 check(isDeepStrictEqual(receipt,{...scope,profiles,started,finished,evidence,reports}));
 return receipt;
}

function runOne(args,binding,script,parse){
 const transport=pairedTransport(args,binding);
 const st=lstatSync(transport[1]);
 check(st.isSocket()&&st.uid===process.getuid()&&(st.mode&0o077)===0);
 return new Promise((resolve,reject)=>{
  const child=execFile('/usr/bin/ssh',[...transport,'/bin/bash -c '+quote(script)],
   {timeout:360000,maxBuffer:8192},(error,stdout)=>{
    if(error){reject(Error('Protocol validation incomplete'));return}
    try{resolve(parse(stdout,binding.snapshot))}catch{reject(Error('Protocol result incomplete'))}
   });
  child.stdin.on('error',()=>{});
  child.stdin.end(binding.snapshot+'\n');
 });
}
export async function protocolTrial(host,pins,sockets,anchor,args){
 check(arguments.length===5);
 return pairedTrial(host,pins,sockets,anchor,args,
  protocolScript(),fixed,confirmProtocol,checkProtocolReceipt,'rc91/protocol');
}
export async function orderTrial(host,pins,sockets,anchor,args){
 check(arguments.length===5);
 return pairedTrial(host,pins,sockets,anchor,args,
  orderScript(),orderFixed,confirmOrder,checkOrderReceipt,'rc91/order');
}
export async function aclTrial(host,pins,sockets,anchor,args){
 check(arguments.length===5);
 return pairedTrial(host,pins,sockets,anchor,args,
  aclScript(),aclFixed,confirmAcl,checkAclReceipt,'rc91/acl');
}
export async function quorumTrial(host,pins,sockets,anchor,args){
 check(arguments.length===5);
 return pairedTrial(host,pins,sockets,anchor,args,
  quorumScript(),quorumFixed,confirmQuorum,checkQuorumReceipt,'rc91/quorum');
}
export async function gatewayTrial(host,pins,sockets,anchor,args){
 check(arguments.length===5);
 return pairedTrial(host,pins,sockets,anchor,args,
  gatewayScript(),gatewayFixed,confirmGateway,checkGatewayReceipt,'rc91/gateway');
}
export async function tlsorderTrial(host,pins,sockets,anchor,args){
 check(arguments.length===5);
 return pairedTrial(host,pins,sockets,anchor,args,
  tlsorderScript(),tlsorderFixed,confirmTlsorder,checkTlsorderReceipt,'rc91/tlsorder');
}
export async function transitionTrial(host,pins,sockets,anchor,args){
 check(arguments.length===5);
 return pairedTrial(host,pins,sockets,anchor,args,
  transitionScript(),transitionFixed,confirmTransition,checkTransitionReceipt,'rc91/transition');
}
export async function dnatwordsTrial(host,pins,sockets,anchor,args){
 check(arguments.length===5);
 return pairedTrial(host,pins,sockets,anchor,args,
  dnatwordsScript(),dnatwordsFixed,confirmDnatwords,checkDnatwordsReceipt,'rc91/dnatwords');
}
export async function availabilityTrial(host,pins,sockets,anchor,args){
 check(arguments.length===5);
 return pairedTrial(host,pins,sockets,anchor,args,
  availabilityScript(),availabilityFixed,confirmAvailability,checkAvailabilityReceipt,'rc91/availability');
}
export async function priorityeditTrial(host,pins,sockets,anchor,args){
 check(arguments.length===5);
 return pairedTrial(host,pins,sockets,anchor,args,
  priorityeditScript(),priorityeditFixed,confirmPriorityedit,checkPriorityeditReceipt,'rc91/priorityedit');
}
export async function dnatTrial(host,pins,sockets,anchor,args){
 check(arguments.length===5);
 return pairedTrial(host,pins,sockets,anchor,args,
  dnatScript(),dnatFixed,confirmDnat,checkDnatReceipt,'rc91/dnat');
}
export async function backlogTrial(host,pins,sockets,anchor,args){
 check(arguments.length===5);
 return pairedTrial(host,pins,sockets,anchor,args,
  backlogScript(),backlogFixed,confirmBacklog,checkBacklogReceipt,'rc91/backlog');
}
export async function thresholdTrial(host,pins,sockets,anchor,args){
 check(arguments.length===5);
 return pairedTrial(host,pins,sockets,anchor,args,
  thresholdScript(),thresholdFixed,confirmThreshold,checkThresholdReceipt,'rc91/threshold');
}
export async function dualTrial(host,pins,sockets,anchor,args){
 check(arguments.length===5);
 return pairedTrial(host,pins,sockets,anchor,args,
  dualScript(),dualFixed,confirmDual,checkDualReceipt,'rc91/dual');
}
export async function affinityTrial(host,pins,sockets,anchor,args){
 check(arguments.length===5);
 return pairedTrial(host,pins,sockets,anchor,args,
  affinityScript(),affinityFixed,confirmAffinity,checkAffinityReceipt,'rc91/affinity');
}
export async function autoTrial(host,pins,sockets,anchor,args){
 check(arguments.length===5);
 return pairedTrial(host,pins,sockets,anchor,args,
  autoScript(),autoFixed,confirmAuto,checkAutoReceipt,'rc91/auto');
}
export async function httpTrial(host,pins,sockets,anchor,args){
 check(arguments.length===5);
 return pairedTrial(host,pins,sockets,anchor,args,
  httpScript(),httpFixed,confirmHttp,checkHttpReceipt,'rc91/http');
}
export async function editTrial(host,pins,sockets,anchor,args){
 check(arguments.length===5);
 return pairedTrial(host,pins,sockets,anchor,args,
  editScript(),editFixed,confirmEdit,checkEditReceipt,'rc91/edit');
}
export async function restoreTrial(host,pins,sockets,anchor,args){
 check(arguments.length===5);
 return pairedTrial(host,pins,sockets,anchor,args,
  restoreScript(),restoreFixed,confirmRestore,checkRestoreReceipt,'rc91/restore');
}
async function pairedTrial(host,pins,sockets,anchor,args,script,scope,parse,validate,tag){
 const {observe,bind,samples}=pairObserver(host,pins,sockets,anchor,args,true);
 observe();
 const inputs=[bind(0),bind(1)];
 check(isDeepStrictEqual(inputs.map(([,b])=>b.modules),profiles));
 const results=await Promise.allSettled(inputs.map(async pair=>runOne(...pair,script,parse)));
 observe();
 check(results.every(r=>r.status==='fulfilled'));
 const reports=results.map(r=>r.value);
 return validate({...scope,profiles:profiles.slice(),started:samples[0].started,finished:samples[1].finished,
  reports,evidence:digest([tag,samples,scope.vectorDigest,hash(script),reports])});
}

// Diagnostic replay of pinned controls. Accept no output text from the VM
// except fixed classes and exact validation-only transcript outcomes.
const scopeIds=['isolated-address','isolated-rule','literal-policy','absent-enforced','absent-staged','list-forward'];
function scopeVectors(){
 const all=reviewedOrders(true);
 return scopeIds.map(id=>all.find(v=>v.id===id));
}
const components=['address-list','rule-list','policy'];
const statuses=['OK','WARNING','UNAVAILABLE','UNEXPECTED','INVALID','AMBIGUOUS','PROVISION','LICENSE','MODULE','SYNTAX','NOT_FOUND','ERROR','UNKNOWN'];
export function namespaceScript(){
 check(arguments.length===0);
 const full=aclScript();
 check(hash(full)==='dffae29e09796be2bf85a8559541fdb9a0abf0abd22c32e760cb0d39b5f33980');
 const first=full.indexOf('\ntrial '),last=full.lastIndexOf('\nempty\n');
 check(first>0&&last>first);
 // Distinguish namespaces invisible in the appliance shell from an
 // invalid option on an otherwise recognised create. Do not emit listings.
 const diagnose=`describe_namespace(){
   local reply=\${1,,}
   case "$reply" in
     *warning*) reason=WARNING ;;
     *provision*) reason=PROVISION ;;
     *licens*) reason=LICENSE ;;
     *not\\ available*|*not\\ enabled*|*disabled*) reason=UNAVAILABLE ;;
     *unexpected\\ argument*|*unexpected\\ token*) reason=UNEXPECTED ;;
     *not\\ found*|*unknown\\ command*) reason=NOT_FOUND ;;
     *invalid*) reason=INVALID ;;
     *ambiguous*) reason=AMBIGUOUS ;;
     *module*) reason=MODULE ;;
     *syntax*) reason=SYNTAX ;;
     *error*) reason=ERROR ;;
     *) reason=UNKNOWN ;;
   esac
 }`;
 const read=`
for component in address-list rule-list policy; do
  if response=$(tmsh -q list security firewall "$component" 2>&1); then
    if [[ -z "$response" || "$response" = "security firewall $component "* ]]; then reason=OK
    else describe_namespace "$response"; fi
  else describe_namespace "$response"; fi
  echo "NAMESPACE $component $reason"
done
unset response reason
[[ "$(snapshot)" = "$expected" ]] || exit 75
`;
 const head=full.slice(0,first).replace('interactive_check() ',()=>diagnose+'\ninteractive_check() ')
  .replace(/case "\$reply" in\n        \*\[Ww\]arning\*[\s\S]*?\n      esac/,'describe_namespace "$reply"');
 check(head.includes('describe_namespace "$reply"'));
 return head+read+scopeVectors().map(({id,commands})=>'trial '+id+' '+commands.map(quote).join(' ')).join('\n')+full.slice(last);
}
function scopeCheck(r,families=components,vectors=scopeVectors()){
 check(r&&r.namespaces?.length===families.length&&r.rows?.length===vectors.length);
 const namespaces=families.map((name,i)=>{
   const item=r.namespaces[i];
   check(statuses.includes(item[1]));
   return [name,item[1]];
 });
 const rows=vectors.map(({id,commands},i)=>{
  const row=r.rows[i];
  check(row[1]!=='INCONCLUSIVE');
  if(row[1]!=='UNCLASSIFIED')return checkedRow(id,row);
  const [position,kind]=row[2].split(':');
  check(statuses.includes(kind)&&kind!=='OK'&&/^[0-4]$/.test(position)&&Number(position)<=commands.length);
  return [id,'UNCLASSIFIED',position+':'+kind];
 });
 check(isDeepStrictEqual(r,{namespaces,rows}));
 return r;
}
export function parseNamespace(stdout,snapshot){
 return parseInspection(stdout,snapshot,components,scopeVectors());
}
function parseInspection(stdout,snapshot,families,vectors){
 check(typeof stdout==='string'&&stdout.length<=8192);
 check(typeof snapshot==='string'&&/^17\.5\.1\.6 0\.0\.25 nominal Standalone( [a-f0-9]{64}){3}$/.test(snapshot));
 const lines=stdout.split('\n');
 check(lines.shift()==='PTY '+snapshot);
 const namespaces=families.map(name=>{
  const [key,component,reason,...extra]=lines.shift().split(' ');
  check(key==='NAMESPACE'&&name===component&&extra.length===0);
  return [name,reason];
 });
 const rows=vectors.map(({id})=>{
  const line=lines.shift();
  if(line==='DISCARDED '+id)return [id,'ACCEPTED',null];
  const match=/^DETAIL ([a-z-]+) ([0-4]) ([A-Z_]+)$/.exec(line);
  if(match&&match[1]===id)return [id,'UNCLASSIFIED',match[2]+':'+match[3]];
  const rejected=/^REJECTED ([a-z-]+) (01[0-9a-fA-F]{6}:3)$/.exec(line);
  check(rejected&&rejected[1]===id);
  return [id,'MCPD_REJECTED',rejected[2].toLowerCase()];
 });
 check(lines.join('\n')==='UNCHANGED\n');
 return scopeCheck({namespaces,rows},families,vectors);
}
export function checkNamespaceReceipt(receipt){
 const {started,finished,evidence,reports}=receipt;
 check(Number.isSafeInteger(started)&&Number.isSafeInteger(finished)&&started>0&&started<finished&&finished<=Date.now()&&finished-started<=1800000);
 check(typeof evidence==='string'&&/^[a-f0-9]{64}$/.test(evidence)&&Array.isArray(reports)&&reports.length===2);
 reports.forEach(report=>scopeCheck(report));
 check(isDeepStrictEqual(receipt,{...fixed,purpose:'namespace-discard',perProfile:scopeIds.length,vectorDigest:digest(scopeVectors()),
  profiles,started,finished,evidence,reports}));
 return receipt;
}
export async function namespaceTrial(host,pins,sockets,anchor,args){
 check(arguments.length===5);
 const script=namespaceScript();
 const {observe,bind,samples}=pairObserver(host,pins,sockets,anchor,args,true);
 observe();
 const inputs=[bind(0),bind(1)];
 check(isDeepStrictEqual(inputs.map(([,b])=>b.modules),profiles));
 const results=await Promise.allSettled(inputs.map(async pair=>runOne(...pair,script,parseNamespace)));
 observe();
 check(results.every(r=>r.status==='fulfilled'));
 const reports=results.map(r=>r.value);
 return checkNamespaceReceipt({...fixed,purpose:'namespace-discard',perProfile:scopeIds.length,vectorDigest:digest(scopeVectors()),
  profiles:profiles.slice(),started:samples[0].started,finished:samples[1].finished,
  reports,evidence:digest(['rc91/namespace',samples,hash(script),reports])});
}

// Reuse only existing standalone declarations. A same-batch deletion
// checks TMSH validation, never committed removal or generated state.
// Existing declarations only. Probe visibility separately from validation of
// the forward merge. Discard each staged command sequence unconditionally.
const rr=['a','aaaa','cname','mx','naptr','srv'];
const dnsFamilies=['gtm datacenter','gtm link','gtm server',...rr.flatMap(k=>['gtm pool '+k,'gtm wideip '+k]),
 ...['tcp','http','https'].map(k=>'gtm monitor '+k),'ltm profile dns','ltm virtual'];
const dnsPaths=[
 ['dc','gtm datacenter /Common/qa_dc','description qa'],
 ...rr.map(k=>['pool-'+k,'gtm pool '+k+' /Common/qa_east','ttl 30'+
   (k==='a'||k==='aaaa'?' load-balancing-mode fallback-ip fallback-ip '+(k==='a'?'198.51.100.90':'2001:db8:10::90'):'')]),
 ...['tcp','http','https'].map(k=>['probe-'+k,'gtm monitor '+k+' /Common/qa_probe','defaults-from /Common/'+k+' interval 5 timeout 16']),
 ['profile','ltm profile dns /Common/qa_dns','defaults-from /Common/dns']
];
const dnsTransactions=dnsPaths.flatMap(([id,path,body])=>{
 const cmd='create '+path+' '+body;
 return [{id,commands:[cmd]},{id:id+'-inverse',commands:[cmd,'delete '+path]}];
});
const dnsLabels=dnsFamilies.map(f=>f.replaceAll(' ','-'));
const dnsFixed=Object.freeze({...fixed,purpose:'dnsanswer-discard',perProfile:dnsTransactions.length,
 vectorDigest:'3526fb9650d70b806126997407ddd8cdda58c51edcb12f6038ad6a0ffcd6bc90'});
export function dnsAnswerScript(){
 check(arguments.length===0&&digest([dnsFamilies,dnsTransactions])===dnsFixed.vectorDigest);
 return inspectionScript(dnsFamilies,dnsTransactions,'qa_|qa_dns');
}
export function parseDnsAnswer(stdout,snapshot){
 return parseInspection(stdout,snapshot,dnsLabels,dnsTransactions);
}
export function checkDnsAnswerReceipt(receipt){
 return inspectReceipt(receipt,dnsFixed,dnsLabels,dnsTransactions);
}
export async function dnsAnswerTrial(host,pins,sockets,anchor,args){
 check(arguments.length===5);
 return pairedTrial(host,pins,sockets,anchor,args,
  dnsAnswerScript(),dnsFixed,parseDnsAnswer,checkDnsAnswerReceipt,'rc91/dnsanswer');
}

const sharedObjects=[
 ['log','security log profile /Common/qa_log','description qa'],
 ['dos','security dos profile /Common/qa_dos','description qa'],
 ['category','sys url-db url-category /Common/qa_category','display-name qa'],
 ['review-category','sys url-db url-category /Common/rc91_category','display-name qa']
];
const sharedFamilies=['security log profile','security dos profile','sys url-db url-category',
 'ltm profile analytics','ltm lsn-pool','pem policy','security anti-fraud profile',
 'apm url-filter','security firewall rule-list','security firewall policy','gtm datacenter',
 'gtm pool a','gtm wideip a','asm policy','apm profile access'];
const sharedVectors=sharedObjects.flatMap(([id,path,body])=>{
 const create='create '+path+' '+body;
 return [{id,commands:[create]},{id:id+'-inverse',commands:[create,'delete '+path]}];
});
const sharedFixed=Object.freeze({...fixed,purpose:'shared-discard',perProfile:sharedVectors.length,
 vectorDigest:'748b85fc21d1ff66ab69efbb256f9d3815136cbf180f37b3ebc4a56c2dd908ff'});
const labels=sharedFamilies.map(f=>f.replaceAll(' ','-'));
export function sharedScript(){
 check(arguments.length===0&&digest([sharedFamilies,sharedVectors])===sharedFixed.vectorDigest);
 return inspectionScript(sharedFamilies,sharedVectors,'qa_|rc91_category');
}
function inspectionScript(families,vectors,collision){
 const ids=families.map(f=>f.replaceAll(' ','-'));
 const full=namespaceScript();
 const start=full.indexOf('for component in address-list'),end=full.lastIndexOf('\nempty\n');
 check(start>0&&end>start);
 // Emit availability classes only. Never return object names, values or shell messages.
 const reads=families.map((family,i)=>`if response=$({ tmsh -q list ${family} | awk -v family='${family} ' '
  !inside && index($0,family)==1 && /[{]$/ { inside=1; next }
  !inside && index($0,family)==1 && /[{] [}]$/ { next }
  inside && /^}/ { inside=0; next }
  inside && /^[[:space:]]/ { next }
  { print; bad=1 }
  END { if (inside || bad) exit 1 }
'; } 2>&1) && [[ -z "$response" ]]; then reason=OK
else describe_namespace "$response"; fi
echo "NAMESPACE ${ids[i]} $reason"`);
 const guarded=full.slice(0,start).replace('/qa_/ { used=1 }',`/${collision}/ { used=1 }`);
 check(guarded!==full.slice(0,start));
 return guarded+reads.join('\n')+'\nunset response reason\n'+
  vectors.map(({id,commands})=>'trial '+id+' '+commands.map(quote).join(' ')).join('\n')+full.slice(end);
}
export function parseShared(stdout,snapshot){
 return parseInspection(stdout,snapshot,labels,sharedVectors);
}
export function checkSharedReceipt(receipt){
 return inspectReceipt(receipt,sharedFixed,labels,sharedVectors);
}
function inspectReceipt(receipt,scope,names,vectors){
 const {started,finished,evidence,reports}=receipt;
 check(Number.isSafeInteger(started)&&Number.isSafeInteger(finished)&&started>0&&started<finished&&finished<=Date.now()&&finished-started<=1800000);
 check(typeof evidence==='string'&&/^[a-f0-9]{64}$/.test(evidence)&&Array.isArray(reports)&&reports.length===2);
 reports.forEach(report=>scopeCheck(report,names,vectors));
 check(isDeepStrictEqual(receipt,{...scope,profiles,started,finished,evidence,reports}));
 return receipt;
}
export async function sharedTrial(host,pins,sockets,anchor,args){
 check(arguments.length===5);
 return pairedTrial(host,pins,sockets,anchor,args,
  sharedScript(),sharedFixed,parseShared,checkSharedReceipt,'rc91/shared');
}

// Fixed projections of existing cases 5/151, state/4, pairs/47,
// pairs/40 and controls/40. These are discarded TMSH transactions.
// The independent merge archive stays unchanged.
const filterFamilies=['apm url-filter','sys url-db url-category','ltm profile client-ssl'];
const qaFilter='create apm url-filter /Common/qa_filter description qa';
const reviewFilter='create apm url-filter /Common/rc91_filter description qa';
const reviewCategory='create sys url-db url-category /Common/rc91_category display-name qa';
const reviewSSL='create ltm profile client-ssl /Common/rc91_ssl defaults-from /Common/clientssl';
const filterVectors=[];
for(const [id,commands] of [['filter',[qaFilter]],['review-filter',[reviewFilter]],
 ['filter-category',[reviewFilter,reviewCategory]],['filter-ssl',[reviewFilter,reviewSSL]]]){
 const inverse=commands.map(c=>'delete '+c.slice(7).split(/ (?:description|display-name|defaults-from) /)[0]).reverse();
 filterVectors.push({id,commands},{id:id+'-inverse',commands:[...commands,...inverse]});
}
filterVectors.push({id:'missing-parent',commands:[reviewFilter,reviewSSL.replace('/Common/clientssl','/Common/rc91_missing')]});

const filterLabels=filterFamilies.map(f=>f.replaceAll(' ','-'));
const filterFixed=Object.freeze({...fixed,purpose:'filter-discard',perProfile:filterVectors.length,
 vectorDigest:'4ac1da3b580a192f6b6b42554f013329cca8e090910e6ee2e3b18cf30aacc855'});
export function filterScript(){
 check(arguments.length===0&&digest([filterFamilies,filterVectors])===filterFixed.vectorDigest);
 return inspectionScript(filterFamilies,filterVectors,'qa_|rc91_(category|filter|ssl|missing)');
}
export function parseFilter(stdout,snapshot){
 return parseInspection(stdout,snapshot,filterLabels,filterVectors);
}
export function checkFilterReceipt(receipt){
 return inspectReceipt(receipt,filterFixed,filterLabels,filterVectors);
}
export async function filterTrial(host,pins,sockets,anchor,args){
 check(arguments.length===5);
 return pairedTrial(host,pins,sockets,anchor,args,
  filterScript(),filterFixed,parseFilter,checkFilterReceipt,'rc91/filter');
}
