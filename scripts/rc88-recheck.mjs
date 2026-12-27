import {transportScopes} from '../test/rc91-faststack-scopes.mjs';
// Attended WSL/Linux recheck. Only the original pinned pair, without a
// deployment path, controller override, password prompt or replacement journal.
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {userInfo} from 'node:os';
import {isIPv4} from 'node:net';
import {resolve,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {readFileSync,writeFileSync,lstatSync,realpathSync,mkdirSync} from 'node:fs';
import {isDeepStrictEqual} from 'node:util';
import {collect88} from './rc88-evidence.mjs';

const check=ok=>{if(!ok)throw Error('Recheck refused. Preserve both incident holds.')};
const digest=buf=>createHash('sha256').update(buf).digest('hex');
const operations=new Map([['pair-rc88','result.json'],['settings-rc88','settings.json'],['access-rc88','access.json'],['reviews-rc88','reviews.json'],['baseline-rc88','candidate.json']]);
const transactions=new Map([0,1,2].map(n=>['tmsh-rc88-'+n,'transactions.json']));
const transportKey=scope=>transportScopes.find(key=>scope===key+'-rc91');
const monitorScopes=['monitorwarn','monitorfix'];
const monitorKey=scope=>monitorScopes.find(key=>scope===key+'-rc91');
const recoveryScopes=new Map([['servicecheck-rc94','servicecheck'],['growcopy-rc94','growcopy'],['groworiginal-rc94','groworiginal'],['checkcopy-rc94','checkcopy'],['checkoriginal-rc94','checkoriginal'],['appdata-rc93','appdata'],['return114-rc92','return114'],['trial124-rc92','trial124'],['postcapture-rc91','postcapture'],['postcompare-rc91','postcompare'],['postssl-rc91','postssl'],['postcapacity-rc91','postcapacity'],['postheld-rc91','postheld'],['postfixes-rc91','postfixes'],['postprovision-rc91','postprovision'],['diskread-rc91','disk-readback'],['capacitycheck-rc91','capacity-check'],['provisioncheck-rc91','provision-check'],['reviewlist-rc91','review-listing'],['diskcheck-rc91','local-requalification'],['requalify-rc91','local-requalification'],['capture-rc91','checkpoint-capture'],['compare-rc91','checkpoint-compare'],['recovery-rc91','saved-recovery']]);
const known=scope=>recoveryScopes.has(scope)||!!monitorKey(scope)||!!transportKey(scope)||scope==='filter-rc91'||scope==='dnsanswer-rc91'||scope==='shared-rc91'||scope==='namespace-rc91'||scope==='restore-rc91'||scope==='quorum-rc91'||scope==='gateway-rc91'||scope==='tlsorder-rc91'||scope==='transition-rc91'||scope==='dnatwords-rc91'||scope==='availability-rc91'||scope==='priorityedit-rc91'||scope==='dnat-rc91'||scope==='backlog-rc91'||scope==='threshold-rc91'||scope==='dual-rc91'||scope==='affinity-rc91'||scope==='auto-rc91'||scope==='http-rc91'||scope==='edit-rc91'||scope==='acl-rc91'||scope==='order-rc91'||scope==='prior-rc91'||scope==='protocol-rc91'||scope==='transient-rc91'||scope==='ltm-rc91'||operations.has(scope)||transactions.has(scope);
export function request88(scope){
 check(known(scope));
 const name='bigip_lab_'+scope.replaceAll('-','_');
 return [['initialize',{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'studio-inspection',version:'88'}}],
  ['notifications/initialized',{}],['tools/list',{}],['tools/call',{name,arguments:{}}]]
  .map(([method,params],i)=>JSON.stringify({jsonrpc:'2.0',...(i===1?{}:{id:i}),method,params})).join('\n')+'\n';
}
export function response88(scope,output){
 check(known(scope)&&typeof output==='string'&&output.length<=32768);
 const replies=output.trimEnd().split('\n').map(line=>JSON.parse(line));
 check(isDeepStrictEqual(replies.map(r=>r.id),[0,2,3])&&replies.every(r=>r.jsonrpc==='2.0'&&!r.error));
 const [setup,list,call]=replies.map(r=>r.result);
 check(setup.protocolVersion==='2025-11-25'&&list.tools.length===1&&
  list.tools[0].name==='bigip_lab_'+scope.replaceAll('-','_')&&
  isDeepStrictEqual(list.tools[0].inputSchema,{type:'object',properties:{},additionalProperties:false}));
 check(call.isError===false&&call.content.length===1&&call.content[0].type==='text');
 const result=JSON.parse(call.content[0].text);
 if(scope==='growcopy-rc94'||scope==='groworiginal-rc94'){
  check(result.result==='SCHEDULED'&&result.purpose===recoveryScopes.get(scope)&&result.validationOnly===false&&
   result.unchanged===false&&result.status==='HOLD'&&result.deploymentEnabled===false&&result.quarantines===2&&
   result.reentryAuthorized===false&&result.rollbackVerified===false&&result.serviceRecoveryVerified===false&&
   result.storage?.scheduledKiB===33554432&&result.storage?.applied===false);
  return result;
 }
 check(result.result==='OBSERVED'&&result.validationOnly===true&&result.status==='HOLD'&&result.unchanged===true&&
  result.reentryAuthorized===false&&result.deploymentEnabled===false&&result.rollbackVerified===false&&
  result.quarantines===2&&result.purpose===(recoveryScopes.has(scope)?recoveryScopes.get(scope):monitorKey(scope)?monitorKey(scope)+'-discard':transportKey(scope)?transportKey(scope)+'-discard':scope==='filter-rc91'?'filter-discard':scope==='dnsanswer-rc91'?'dnsanswer-discard':scope==='shared-rc91'?'shared-discard':scope==='namespace-rc91'?'namespace-discard':scope==='restore-rc91'?'restore-discard':scope==='quorum-rc91'?'quorum-discard':scope==='gateway-rc91'?'gateway-discard':scope==='tlsorder-rc91'?'tlsorder-discard':scope==='transition-rc91'?'transition-discard':scope==='dnatwords-rc91'?'dnatwords-discard':scope==='availability-rc91'?'availability-discard':scope==='priorityedit-rc91'?'priorityedit-discard':scope==='dnat-rc91'?'dnat-discard':scope==='backlog-rc91'?'backlog-discard':scope==='threshold-rc91'?'threshold-discard':scope==='dual-rc91'?'dual-discard':scope==='affinity-rc91'?'affinity-discard':scope==='auto-rc91'?'auto-discard':scope==='http-rc91'?'http-discard':scope==='edit-rc91'?'edit-discard':scope==='acl-rc91'?'acl-discard':scope==='order-rc91'?'order-discard':scope==='prior-rc91'?'prior-discard':scope==='protocol-rc91'?'protocol-discard':scope==='transient-rc91'?'transient-discard':scope==='ltm-rc91'?'ltm-discard':transactions.has(scope)?'ve-tmsh':scope==='baseline-rc88'?'paired-baseline':scope==='reviews-rc88'?'ve-merge':scope==='access-rc88'?'access-discard':scope==='pair-rc88'?'prospective-validation':'readback-and-discard'));
 return result;
}
function publish(file,value){
 writeFileSync(file,JSON.stringify(value),{mode:0o600,flag:'wx',flush:true});
}
export function readCandidate(path,pin){
 const st=lstatSync(path);
 check(path===realpathSync(path)&&st.isFile()&&st.uid===process.getuid()&&st.nlink===1&&
  (st.mode&0o7777)===0o600&&st.size>0&&st.size<=16384);
 const raw=readFileSync(path);
 check(digest(raw)===pin);
 const record=JSON.parse(raw);
 check(raw.toString()===JSON.stringify(record));
 return record;
}
// A completed comparison is evidence of stability only. A transient invalid
// reading must survive a later successful command in the same observation.
export function baselineOutcome(summary,signals){
 check(typeof summary?.stateMatched==='boolean'&&Array.isArray(signals)&&signals.length===2);
 for(const row of [signals[0],signals[1]]){
  check(Array.isArray(row)&&row.length===2);
  for(const value of [row[0],row[1]])check(['INVALID','UNKNOWN','MODULE_LIST_ONLY'].includes(value));
 }
 const perProfile=[0,1].map(i=>{
  const observed=[signals[0][i],signals[1][i]];
  if(observed.includes('INVALID'))return 'INVALID';
  if(observed.includes('UNKNOWN'))return 'UNKNOWN';
  return 'MODULE_LIST_ONLY';
 });
 const reason=perProfile.includes('INVALID')?'LICENSE_INVALID':perProfile.includes('UNKNOWN')?
  'LICENSE_CHECK_INCOMPLETE':!summary.stateMatched?'BASELINE_CHANGED':'COMPARISON_ONLY';
 return {reason,perProfile,licenseVerified:false,rollbackVerified:false,exitCode:reason==='COMPARISON_ONLY'?0:1};
}
async function run(){
 const transaction=/^--tmsh-[0-2]$/.test(process.argv[8])?'tmsh-rc88-'+process.argv[8].at(-1):null;
 const [anchor,pins,first,second,hypervisor,output]=process.argv.slice(2);
 const transport=transportScopes.find(key=>process.argv[8]==='--'+key);
 // Bind both ends of a long trial before connecting. Do not load a newer
 // receipt parser midway through an attended inspection.
 const parser=transport?await import('../test/rc91-protocol-trial.mjs'):null;
 if(transport)parser.faststackScript(transport);
 const filter=process.argv[8]==='--filter';
 const dnsanswer=process.argv[8]==='--dnsanswer';
 const shared=process.argv[8]==='--shared';
 const namespace=process.argv[8]==='--namespace',restore=process.argv[8]==='--restore',quorum=process.argv[8]==='--quorum',gateway=process.argv[8]==='--gateway',tlsorder=process.argv[8]==='--tlsorder',transition=process.argv[8]==='--transition',dnatwords=process.argv[8]==='--dnatwords',availability=process.argv[8]==='--availability',priorityedit=process.argv[8]==='--priorityedit',dnat=process.argv[8]==='--dnat',backlog=process.argv[8]==='--backlog',threshold=process.argv[8]==='--threshold',dual=process.argv[8]==='--dual',affinity=process.argv[8]==='--affinity',automatic=process.argv[8]==='--auto',http=process.argv[8]==='--http',edit=process.argv[8]==='--edit',acl=process.argv[8]==='--acl',order=process.argv[8]==='--order',settings=process.argv[8]==='--prior',protocol=process.argv[8]==='--protocol',ltm=process.argv[8]==='--ltm-recovery',transient=process.argv[8]==='--transient';
 const monitor=monitorScopes.find(key=>process.argv[8]==='--'+key);
 const capture=process.argv[8]==='--baseline',compare=process.argv[8]==='--compare-baseline';
 const access=process.argv[8]==='--access',reviews=process.argv[8]==='--ve-reviews';
 check(process.platform==='linux'&&process.getuid()!==0&&process.argv.length===(compare?11:monitor||capture||access||reviews||transaction||ltm||transient||protocol||order||restore||quorum||transport||gateway||tlsorder||transition||dnatwords||availability||priorityedit||dnat||backlog||threshold||dual||affinity||automatic||http||edit||acl||filter||shared||dnsanswer||namespace||settings?9:8)&&/^[a-f0-9]{64}$/.test(anchor));
 const prior=compare?readCandidate(process.argv[9],process.argv[10]):null;
 const manifest=join(userInfo().homedir,'.local/state/insight-studio/rc57-incidents/expectations.json');
 const raw=readFileSync(manifest);
 check(digest(raw)===anchor&&digest(readFileSync(pins))===JSON.parse(raw).pins);
 const host=JSON.parse(raw).targets[0].host;
 check(isIPv4(host));
 const sockets=[first,second,hypervisor];
 check(new Set(sockets).size===3);
 for(const path of sockets){
  const st=lstatSync(path);
  check(path===realpathSync(path)&&st.isSocket()&&st.uid===process.getuid()&&(st.mode&0o077)===0);
 }
 check(output===resolve(output));
 process.umask(0o077);
 mkdirSync(output,{mode:0o700});
 check(output===realpathSync(output));
 const cwd=fileURLToPath(new URL('../',import.meta.url));
 const baseline=capture||compare;
 const candidates=[],signals=[];
 const plan=monitor?[[monitor+'-rc91',monitor+'.json']]:transport?[[transport+'-rc91',transport+'.json']]:filter?[['filter-rc91','filter.json']]:dnsanswer?[['dnsanswer-rc91','dnsanswer.json']]:shared?[['shared-rc91','shared.json']]:namespace?[['namespace-rc91','namespace.json']]:restore?[['restore-rc91','restore.json']]:quorum?[['quorum-rc91','quorum.json']]:gateway?[['gateway-rc91','gateway.json']]:tlsorder?[['tlsorder-rc91','tlsorder.json']]:transition?[['transition-rc91','transition.json']]:dnatwords?[['dnatwords-rc91','dnatwords.json']]:availability?[['availability-rc91','availability.json']]:priorityedit?[['priorityedit-rc91','priorityedit.json']]:dnat?[['dnat-rc91','dnat.json']]:backlog?[['backlog-rc91','backlog.json']]:threshold?[['threshold-rc91','threshold.json']]:dual?[['dual-rc91','dual.json']]:affinity?[['affinity-rc91','affinity.json']]:automatic?[['auto-rc91','auto.json']]:http?[['http-rc91','http.json']]:edit?[['edit-rc91','edit.json']]:acl?[['acl-rc91','acl.json']]:order?[['order-rc91','order.json']]:settings?[['prior-rc91','prior.json']]:protocol?[['protocol-rc91','protocol.json']]:transient?[['transient-rc91','transient.json']]:ltm?[['ltm-rc91','ltm.json']]:transaction?[[transaction,transactions.get(transaction)]]:baseline?[['baseline-rc88','candidate.json'],['baseline-rc88','repeat.json']]:operations;
 for(const [scope,file] of plan){
  if((scope==='baseline-rc88')!==baseline)continue;
  if((scope==='access-rc88')!==access||(scope==='reviews-rc88')!==reviews)continue;
  console.error('Starting '+scope+' under the original journal guard.');
  const started=Date.now();
  const r=spawnSync(process.execPath,['test/ve-protocol.mjs','root',host,pins,scope+'@'+host,...sockets,anchor],
   {cwd,encoding:'utf8',input:request88(scope),timeout:1850000,maxBuffer:65536});
  if(ltm)for(const failure of r.stderr?.match(/^(?:asm|apm),ltm FAILED (?:original|alternative)-[0-9]+-[a-z]+ [A-Z0-9_]+$/gm)??[])
   console.error(failure);
  check(!r.error&&r.status===0);
  if(transport)console.error('Transport inspection ended. Checking paired MCP evidence.');
  const receipt=response88(scope,r.stdout);
  check(receipt.started>=started&&receipt.finished<=Date.now());
  if(monitor){
   const {checkMonitorReceipt}=await import('../test/rc91-protocol-trial.mjs');
   await checkMonitorReceipt(monitor,receipt);
   publish(join(output,file),receipt);
   console.log(JSON.stringify({result:receipt.result,status:receipt.status,unchanged:receipt.unchanged}));
   return;
  }
  if(settings){
   const {checkPriorReceipt}=await import('../test/rc91-prior-trial.mjs');
   checkPriorReceipt(receipt);
   publish(join(output,file),receipt);
   console.log(JSON.stringify({result:receipt.result,status:receipt.status,unchanged:receipt.unchanged}));
   return;
  }
  if(protocol||order||restore||quorum||transport||gateway||tlsorder||transition||dnatwords||availability||priorityedit||dnat||backlog||threshold||dual||affinity||automatic||http||edit||acl||filter||shared||dnsanswer||namespace){
   const {checkProtocolReceipt,checkOrderReceipt,checkRestoreReceipt,checkQuorumReceipt,checkFaststackReceipt,checkGatewayReceipt,checkTlsorderReceipt,checkTransitionReceipt,checkDnatwordsReceipt,checkAvailabilityReceipt,checkPriorityeditReceipt,checkDnatReceipt,checkBacklogReceipt,checkThresholdReceipt,checkDualReceipt,checkAffinityReceipt,checkAutoReceipt,checkHttpReceipt,checkEditReceipt,checkAclReceipt,checkFilterReceipt,checkDnsAnswerReceipt,checkSharedReceipt,checkNamespaceReceipt}=parser??await import('../test/rc91-protocol-trial.mjs');
   (transport?r=>checkFaststackReceipt(transport,r):filter?checkFilterReceipt:dnsanswer?checkDnsAnswerReceipt:shared?checkSharedReceipt:namespace?checkNamespaceReceipt:restore?checkRestoreReceipt:quorum?checkQuorumReceipt:gateway?checkGatewayReceipt:tlsorder?checkTlsorderReceipt:transition?checkTransitionReceipt:dnatwords?checkDnatwordsReceipt:availability?checkAvailabilityReceipt:priorityedit?checkPriorityeditReceipt:dnat?checkDnatReceipt:backlog?checkBacklogReceipt:threshold?checkThresholdReceipt:dual?checkDualReceipt:affinity?checkAffinityReceipt:automatic?checkAutoReceipt:http?checkHttpReceipt:edit?checkEditReceipt:acl?checkAclReceipt:order?checkOrderReceipt:checkProtocolReceipt)(receipt);
   publish(join(output,file),receipt);
   console.log(JSON.stringify({result:receipt.result,status:receipt.status,unchanged:receipt.unchanged}));
   return;
  }
  if(transient){
   const {checkTransientReceipt}=await import('../test/rc91-transient-trial.mjs');
   checkTransientReceipt(receipt);
   publish(join(output,file),receipt);
   console.log(JSON.stringify({result:receipt.result,status:receipt.status,unchanged:receipt.unchanged}));
   return;
  }
  if(ltm){
   const {checkLtmReceipt}=await import('../test/rc91-ltm-trial.mjs');
   checkLtmReceipt(receipt);
   publish(join(output,file),receipt);
   console.log(JSON.stringify(receipt));
   return;
  }
  if(transaction){
   const {projectTmsh}=await import('../test/rc88-all-tmsh.mjs');
   check(receipt.partition===Number(transaction.at(-1)));
   const verified=projectTmsh(receipt);
   publish(join(output,file),verified);
   console.log(JSON.stringify({recordedAt:verified.recordedAt,partition:verified.partition,
    batches:verified.batches,negativeControls:verified.negativeControls,status:verified.status}));
   return;
  }
  if(baseline){
   const {prospectiveReceipt}=await import('../lib/rc88-prospective.mjs');
   const record=prospectiveReceipt(receipt.receipt.samples);
   check(Array.isArray(receipt.licenseSignals)&&receipt.licenseSignals.length===2&&
    receipt.licenseSignals.every(x=>['INVALID','UNKNOWN','MODULE_LIST_ONLY'].includes(x)));
   signals.push(receipt.licenseSignals);
   check(isDeepStrictEqual(record,receipt.receipt)&&record.started===receipt.started&&record.finished===receipt.finished);
   publish(join(output,file),record);
   candidates.push(record);
  }else publish(join(output,file),receipt);
 }
 if(baseline){
  const {compareProspective,compareArchivedProspective}=await import('../lib/rc88-prospective.mjs');
  const current=compareProspective(...candidates);
  const {sandboxProgress}=await import('../lib/rc88-sandbox-progress.mjs');
  const progress=sandboxProgress(...candidates);
  publish(join(output,'license-signals.json'),{started:current.started,finished:current.finished,
   evidence:current.evidence,signals,status:'HOLD',licenseVerified:false,deploymentEnabled:false});
  publish(join(output,'progress.json'),progress);
  check(current.stateMatched===true);
  publish(join(output,'comparison.json'),current);
  const summary=compare?compareArchivedProspective(prior,candidates[1],process.argv[10]):current;
  if(compare)publish(join(output,'archive-comparison.json'),summary);
  const {exitCode,...outcome}=baselineOutcome(summary,signals);
  console.log(JSON.stringify({status:'HOLD',stateMatched:summary.stateMatched,archived:summary.archived,next:progress.next,
   ...outcome,candidateDigest:digest(JSON.stringify(candidates[0])),reentryAuthorized:false,deploymentEnabled:false}));
  process.exitCode=exitCode;
  return;
 }
 const result=collect88(output,Date.now(),reviews?'reviews':access);
 console.log(JSON.stringify({recordedAt:result.recordedAt,batches:result.batches,negativeControls:result.negativeControls,
  status:result.status,validationOnly:true,deploymentEnabled:false}));
}
if(import.meta.main)try{await run()}catch{
 console.error('Fresh checks incomplete. Inspect the attended session and retain both quarantines.');
 process.exitCode=1;
}
