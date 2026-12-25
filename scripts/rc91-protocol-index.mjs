// Publish only the fixed, reviewed pair. A different capture needs separate review.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync} from 'node:fs';
import {availabilityVectors} from '../public/rc91-availability-vectors.mjs';
import {priorityVectors} from '../public/rc91-priority-vectors.mjs';
import {dnatwordsVectors} from '../test/rc91-dnatwords-vectors.mjs';
import {dnatVectors} from '../public/rc91-dnat-vectors.mjs';
import {backlogVectors} from '../public/rc91-backlog-vectors.mjs';
import {quorumVectors} from '../public/rc91-quorum-vectors.mjs';
import {thresholdVectors} from '../public/rc91-threshold-vectors.mjs';
import {restoreVectors} from '../public/rc91-restore-vectors.mjs';
import {editVectors} from '../public/rc91-edit-vectors.mjs';
import {orderVectors} from '../test/rc91-order-vectors.mjs';
import {checkAvailabilityReceipt,checkPriorityeditReceipt,checkDnatwordsReceipt,checkDnatReceipt,checkBacklogReceipt,checkQuorumReceipt,checkThresholdReceipt,checkProtocolReceipt,protocolVectors,checkOrderReceipt,checkEditReceipt,checkRestoreReceipt} from '../test/rc91-protocol-trial.mjs';

const sha=text=>createHash('sha256').update(text).digest('hex');
const receiptDigest='e20fcc2e38e7661db4ad9f7dc978c1ce21b4e108d23528937bfb184eb677e89e';
const alternatives=new Map([
 ['tcp-udp','tcp'],['udp-tcp','udp'],['tcp-mixed','tcp'],['udp-mixed','udp'],
 ['udp-http','tcp-http'],['tcp-reversed-client','tcp-client'],['tcp-reversed-server','tcp-server'],
 ['tcp-client-only','tcp'],['tcp-server-only','tcp'],['tcp-http-client','tcp-http'],
 ['member-conflict','member-consistent'],['member-duplicate','member-consistent']
]);
const orderPin='fb9409b2376f05749ebbed2607a14b19c4ff291690bbccf94ec596452e8bd00f';
const editPin='f9cf50752eaa8641a61d652537095fea386c71ddf518b20f7df59eff4fdf1c76';
const corrections=new Map([
 ['priority-missing-member','priority-forward'],['ratio-zero','ratio-forward'],
 ['monitor-missing','monitor-forward'],['add-duplicate','add-forward'],
 ['protocol-wrong','protocol-reverse'],['protocol-only','protocol-forward'],
 ['profile-only','protocol-forward'],['profile-wrong','profile-reverse'],
 ['snat-wrong','snat-reverse'],['snat-missing','snat-forward'],
 ['switch-wrong','switch-reverse'],['switch-missing','switch-forward']
]);
const restorePin='4befda5a40f7f1939e3ecc55834ec274953d5f898b24163af9da71d03bc26571';
const monitorFixes=new Map([
 ['bare','any'],['conjunction','any'],['missing','both'],['missing-list','any'],['zero','any'],['excess','every'],
 ['two-prefix','every'],['optional-prefix','any'],
 ['one-conjunction','one-inverse'],['both-conjunction','both-inverse']
]);
const backlogFixes=new Map([
 ['invalid-toggle','toggle-edit'],['invalid-action','down-edit'],['negative-depth','depth-edit'],
 ['negative-time','time-edit'],['negative-ramp','ramp-edit'],['excess-retries','maximum-retries']
]);
// Each replacement has to resolve to another accepted batch on both
// profiles. Refusal while staging command five gets no MCPD credit.
const translationFixes=new Map([
 ['invalid-address','address-forward'],['invalid-port','port-forward'],
 ['repair-address','address-reverse'],['repair-port','port-reverse'],
 ['repeated-address','address-reverse'],['repeated-port','port-reverse'],
 ['missing-pool','both-forward']
]);
// The two explicit alternatives use this same service, field and
// address family. Never infer intent for a malformed value.
function wordAlternative(id){
 const [,field,value]=id.split('-');
 const disable=['title','disable','short','no','falsehood','zero'].includes(value);
 return 'assets-'+field+(disable?'-off':'-on');
}
const sources={
 availability:{pin:'620e472e6bef88127c06c603a0d73a56ae586b0a391c1df42b50ff4c3b1cf7d7',vectors:availabilityVectors,receipt:checkAvailabilityReceipt},
 priorityedit:{pin:'5176a7b0ebd8e5010eca4906dd6966f4a6809d010d74981077c48c6953946c97',vectors:priorityVectors,receipt:checkPriorityeditReceipt},
 dnatwords:{pin:'c8ceb2a3799bf96146721f7c46db778be596e3bf7b055f6f6a1be216daa328b3',vectors:dnatwordsVectors,receipt:checkDnatwordsReceipt},
 dnat:{pin:'3fe1ec011e8f50c64b2df675629b7de30a67f5fa3aea9067c4ddd92a851462a3',vectors:dnatVectors,receipt:checkDnatReceipt},
 backlog:{pin:'475ee2a49cd9308103aaba1ce1da51dd52451cdb24d728e882005f6ec8e31546',vectors:backlogVectors,receipt:checkBacklogReceipt},
 quorum:{pin:'6bbf6569d4aea8c4db688a4a5ac0f8fb741c90329c3e8b14450fb68134f59f3d',vectors:quorumVectors,receipt:checkQuorumReceipt},
 threshold:{pin:'1e53557010dafb62be3537d0f126f2352826ee19c6cedb2c328cedc7921c206c',vectors:thresholdVectors,receipt:checkThresholdReceipt},
 protocol:{pin:receiptDigest,vectors:protocolVectors,receipt:checkProtocolReceipt},
 order:{pin:orderPin,vectors:orderVectors,receipt:checkOrderReceipt},
 edit:{pin:editPin,vectors:editVectors,receipt:checkEditReceipt},
 restore:{pin:restorePin,vectors:restoreVectors,receipt:checkRestoreReceipt}
};
export function availabilityIndex(source){return makeIndex(source,'availability')}
export function priorityeditIndex(source){return makeIndex(source,'priorityedit')}
export function dnatwordsIndex(source){return makeIndex(source,'dnatwords')}
export function dnatIndex(source){return makeIndex(source,'dnat')}
export function backlogIndex(source){return makeIndex(source,'backlog')}
export function protocolIndex(source){return makeIndex(source,'protocol')}
export function orderIndex(source){return makeIndex(source,'order')}
export function quorumIndex(source){return makeIndex(source,'quorum')}
export function thresholdIndex(source){return makeIndex(source,'threshold')}
export function editIndex(source){return makeIndex(source,'edit')}
export function restoreIndex(source){return makeIndex(source,'restore')}
function makeIndex(source,kind){
 const {pin,receipt}=sources[kind];
 assert.ok(typeof source==='string'&&source.length<=16384);
 const normalized=source.replaceAll('\r\n','\n');
 assert.equal(sha(normalized),pin);
 const {version,build,profiles,started,finished,vectorDigest,evidence,reports}=receipt(JSON.parse(normalized));
 assert.deepEqual(reports[0],reports[1]);
 const rows={},examples={};
 const vectors=sources[kind].vectors();
 for(const [i,{id,commands}] of vectors.entries()){
  const key=sha(commands.join('\n'));
  assert.ok(!Object.hasOwn(rows,key));
  const [label,status,code]=reports[0][i];
  assert.equal(label,id);
  const fix=kind==='dnat'&&translationFixes.get(id.slice(id.indexOf('-')+1));
  const refused=kind==='availability'&&/-(monitor|runtime|invalid-session|invalid-state)$/.test(id)&&
    status==='UNCLASSIFIED'&&code==='9:SYNTAX'||
   kind==='priorityedit'&&/-negative(-min)?$/.test(id)&&status==='UNCLASSIFIED'&&code==='9:ERROR'||
   kind==='dnatwords'&&status==='UNCLASSIFIED'&&code==='5:SYNTAX'||
   !!fix&&status==='UNCLASSIFIED'&&['5:SYNTAX','5:ERROR'].includes(code)||
   kind==='backlog'&&backlogFixes.has(id)&&status==='UNCLASSIFIED'&&['5:SYNTAX','5:ERROR'].includes(code)||
   kind==='quorum'&&['zero','excess','bare'].includes(id)&&status==='UNCLASSIFIED'&&code==='5:SYNTAX';
  assert.ok(refused||['ACCEPTED','MCPD_REJECTED'].includes(status));
  const bucket=refused?'?':status==='ACCEPTED'?'A':'R';
  let target=null;
  if(kind==='availability'){
   const [family,owner]=id.split('-');
   if(/-(monitor|runtime)$/.test(id))target=family+'-setup';
   if(id.endsWith('-invalid-session'))target=family+'-'+owner+'-disable';
   if(id.endsWith('-invalid-state'))target=family+'-'+owner+'-down';
   if(id.endsWith('-wrong-port'))target=family+'-member-disable';
   if(id.endsWith('-missing-node'))target=family+'-node-disable';
  }
  if(kind==='priorityedit'&&/-(negative(-min)?|wrong-port|missing-monitor)$/.test(id)){
   const option=id.endsWith('-negative-min')?'two':id.endsWith('-missing-monitor')?'setup':'edit';
   target=id.split('-').slice(0,2).join('-')+'-'+option;
  }
  if(kind==='dnatwords'&&refused)target=wordAlternative(id);
  if(fix)target=id.split('-')[0]+'-'+fix;
  if(kind==='order'&&/-(?:leave-pool|referenced-pool|vlan-first)$/.test(id))target=id.split('-')[0]+'-canonical';
  if(kind==='protocol')target=alternatives.get(id)??null;
  if(kind==='backlog')target=backlogFixes.get(id)??null;
  if(kind==='edit')target=corrections.get(id)??null;
  if(kind==='restore'&&id==='ratio-zero-restored')target='ratio-reverse';
  if(kind==='quorum'||kind==='threshold')target=monitorFixes.get(id)??null;
  assert.equal(target!==null,bucket==='R'||refused,id);
  if(kind==='threshold'&&id.endsWith('-prefix')){
   const primary=quorumIndex(readFileSync(new URL('../test/rc91-ve-quorum.json',import.meta.url),'utf8')).index;
   const text=quorumVectors().find(v=>v.id===target).commands.join('\n');
   assert.equal(primary.rows[sha(text)][2],'A');
   examples[target]=text;
  }else if(target&&kind==='restore'){
   const primary=editIndex(readFileSync(new URL('../test/rc91-ve-edit.json',import.meta.url),'utf8')).index;
   const text=editVectors().find(v=>v.id===target).commands.join('\n');
   assert.equal(primary.rows[sha(text)][2],'A');
   examples[target]=text;
  }else if(target){
   const j=vectors.findIndex(r=>r.id===target);
   assert.deepEqual(reports[0][j],[target,'ACCEPTED',null]);
   examples[target]=vectors[j].commands.join('\n');
  }
  const diagnostic=refused?null:code;
  rows[key]=[id,commands.length,bucket,diagnostic,[[bucket,diagnostic],[bucket,diagnostic]],target];
  if(refused)rows[key].push(code);
 }
 const index={schema:1,purpose:'paired-'+kind+'-reference',version,build,profiles,
  started,finished,recordedAt:new Date(finished).toISOString(),vectorDigest,evidence,receiptDigest:pin,
  validationOnly:true,unchanged:true,status:'HOLD',nativeVerified:false,eligible:false,
  rollbackVerified:false,reentryAuthorized:false,deploymentEnabled:false,rows,examples};
 const encoded=JSON.stringify(index);
 const module='// Generated by scripts/rc91-protocol-index.mjs. Recorded lab results only.\n'+
  'export default '+encoded+';\n';
 return {index,binding:sha(encoded),module};
}

if(import.meta.main){
 const [mode,option,...extra]=process.argv.slice(2);
 const kind=option===undefined?'protocol':option.slice(2);
 assert.ok(!extra.length&&['--write','--check'].includes(mode)&&Object.hasOwn(sources,kind));
 if(option!==undefined)assert.ok(option==='--'+kind&&kind!=='protocol');
 const path=new URL('../public/rc91-'+kind+'-data.mjs',import.meta.url);
 const source=readFileSync(new URL('../test/rc91-ve-'+kind+'.json',import.meta.url),'utf8');
 const {module,binding}=makeIndex(source,kind);
 if(mode==='--write')writeFileSync(path,module,{flag:'wx'});
 assert.equal(readFileSync(path,'utf8').replaceAll('\r\n','\n'),module);
 console.log(JSON.stringify({binding,status:'HOLD',deploymentEnabled:false}));
}
