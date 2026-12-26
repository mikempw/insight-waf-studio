import {timingWarningCandidate} from '../test/rc91-probes-cases.mjs';
import {coverageParts} from '../test/rc91-triple-coverage.mjs';
// Attended controller only. The CLI has no mode, fixture, journal or command
// overrides. Only publish the exact expected synthetic rows after comparison.
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {lstatSync,readFileSync,realpathSync} from 'node:fs';
import {isIPv4} from 'node:net';
import {userInfo} from 'node:os';
import {fileURLToPath} from 'node:url';
import {isDeepStrictEqual} from 'node:util';
import {expectedPredictions} from '../test/rc88-prediction-trial.mjs';
import {original} from './rc88-admission.mjs';

const crossTool='bigip_lab_cross_rc88';
const tool='bigip_lab_predictions_rc88',protocolVersion='2025-11-25';
const check=ok=>{if(!ok)throw Error('Prediction comparison unconfirmed')};
const sha=value=>createHash('sha256').update(value).digest('hex');
const digest=value=>typeof value==='string'&&/^[0-9a-f]{64}$/.test(value);
const engineDigest=()=>sha(readFileSync(new URL('../offline/bin/rc88/bigip-offline',import.meta.url)));
function compact(text){
 check(typeof text==='string'&&text.length<=32768);
 const data=JSON.parse(text);
 check(JSON.stringify(data)===text);
 return data;
}

const scopedTool=(cross,part)=>part===undefined?(cross?crossTool:tool):'bigip_lab_full_rc88_'+part;
export function predictionRequest(cross=false,part){
 return [['initialize',{protocolVersion,capabilities:{},clientInfo:{name:'studio-inspection',version:'88'}}],
  ['notifications/initialized',{}],['tools/list',{}],['tools/call',{name:scopedTool(cross,part),arguments:{}}]]
  .map(([method,params],i)=>JSON.stringify({jsonrpc:'2.0',...(i===1?{}:{id:i}),method,params})).join('\n')+'\n';
}

export function predictionReceipt(output,sent,now,engine,offline=null){
 check(typeof output==='string'&&Buffer.byteLength(output)<=32768&&output.endsWith('\n'));
 const frames=output.slice(0,-1).split('\n').map(compact);
 check(frames.length===3&&frames.every((frame,i)=>isDeepStrictEqual(frame,
  {jsonrpc:'2.0',id:[0,2,3][i],result:frame.result})));
 const [ready,list,call]=frames.map(frame=>frame.result);
 check(isDeepStrictEqual(ready,{protocolVersion,capabilities:{tools:{}},serverInfo:{name:'empty-lab-test',version:'1'}}));
 const description=list.tools[0].description;
 check(typeof description==='string'&&description.length>0&&isDeepStrictEqual(list,{tools:[{name:scopedTool(offline,offline?.part),
  description,inputSchema:{type:'object',properties:{},additionalProperties:false}}]}));
 const text=call.content[0].text;
 check(isDeepStrictEqual(call,{isError:false,content:[{type:'text',text}]}));
 const observed=compact(text),{started,finished,evidence}=observed;
 check([sent,started,finished,now].every(Number.isSafeInteger)&&sent>0&&sent<=started&&started<finished&&
  finished<=now&&now-finished<10000&&finished-started<=1800000&&now-sent<=1850000);
 return checkRecorded(observed,engine,offline);
}

// Recheck stored structure separately from the live protocol/time checks.
// Only predictionReceipt checks fresh transport. A file cannot confer access.
export function checkRecorded(observed,engine,offline){
 const {started,finished,evidence}=observed;
 check([started,finished].every(Number.isSafeInteger)&&started>0&&started<finished&&finished-started<=1800000);
 check(digest(engine)&&digest(evidence)&&evidence!==engine);
 const reports=expectedPredictions();
 const profiles=reports.map(({provisioned},i)=>{
  const reason=observed.profiles[i].reason;
  check(['RAW_MATCH','SOFTWARE_UPDATE_STATUS_ONLY'].includes(reason));
  return {modules:provisioned.join(','),reason};
 });
 if(offline){
  const {part}=offline,full=part!==undefined;
  if(full)check(coverageParts.includes(part)||part==='triples'||part==='state'||part==='remedies'||part==='transport'||part==='constraints'||part==='filter'||part==='persistence'||part==='derived'||part==='snat'||part==='translations'||part==='novel'||part==='holdout'||part==='repairs'||part==='sites'||part==='queries'||part==='access'||part==='accessfix'||part==='accessprobe'||part==='affinity'||part==='dual'||part==='edge'||part==='private'||part==='bindings'||part==='sni'||part==='tlsstack'||part==='tlsfix'||part==='hostnames'||part==='tlsparent'||part==='tlssequence'||part==='h2'||part==='h2mode'||part==='h2router'||part==='h2extra'||part==='dnswafcustom'||part==='iroutes'||part==='iroutecustom'||part==='gateways'||part==='gatewaycustom'||part==='vsix'||part==='vsixcustom'||part==='adminflags'||part==='statuswords'||part==='httpproxy'||part==='httpmore'||part==='httpchains'||part==='httpoptions'||part==='cookiemore'||part==='cookielimits'||part==='cookieprofile'||part==='sourcemore'||part==='sourcemask'||part==='failmore'||part==='failover'||part==='methodmore'||part==='methodguard'||part==='methods'||part==='firefix'||part==='fireports'||part==='dnswaf'||part==='fastpath'||part==='fpcontrol'||part==='ceilings'||part==='limits'||part==='cadence'||part==='probes'||part==='health'||part==='aclmerge'||part==='fwattached'||part==='fwother'||part==='firewall'||part==='guards'||part==='waf'||part==='routes'||part==='weights'||part==='tiers'||part==='selection'||part==='explicit'||part==='listeners'||part==='contexts'||part==='links'||part==='stacks'||part==='pairs'||part==='controls'||part==='variants'||part==='followup'||(Number.isInteger(part)&&part>=0&&part<=6));
  const {reports:actual}=observed;
  check(Array.isArray(actual)&&actual.length===2);
  for(const rows of actual){
   check(Array.isArray(rows)&&rows.length===(coverageParts.includes(part)?254:part==='triples'?108:part==='state'?45:part==='remedies'?100:part==='transport'?112:part==='constraints'?38:part==='filter'?51:part==='persistence'?108:part==='derived'?36:part==='snat'?108:part==='translations'?40:part==='novel'?72:part==='holdout'?72:part==='repairs'?54:part==='sites'?66:part==='queries'?36:part==='access'?63:part==='accessfix'?24:part==='accessprobe'?60:part==='affinity'?38:part==='dual'?58:part==='edge'?74:part==='private'?51:part==='bindings'?34:part==='sni'?96:part==='tlsstack'?64:part==='tlsfix'?32:part==='hostnames'?52:part==='tlsparent'?24:part==='tlssequence'?20:part==='h2'?114:part==='h2mode'?64:part==='h2router'?64:part==='h2extra'?46:part==='dnswafcustom'?24:part==='iroutes'?96:part==='iroutecustom'?32:part==='gateways'?72:part==='gatewaycustom'?40:part==='vsix'?96:part==='vsixcustom'?52:part==='adminflags'?52:part==='statuswords'?52:part==='httpproxy'?30:part==='httpmore'?48:part==='httpchains'?84:part==='httpoptions'?96:part==='cookiemore'?52:part==='cookielimits'?30:part==='cookieprofile'?96:part==='sourcemore'?44:part==='sourcemask'?88:part==='failmore'?30:part==='failover'?66:part==='methodmore'?40:part==='methodguard'?56:part==='methods'?96:part==='firefix'?64:part==='fireports'?96:part==='dnswaf'?96:part==='fastpath'?96:part==='fpcontrol'?68:part==='ceilings'?32:part==='limits'?97:part==='cadence'?66:part==='probes'?108:part==='health'?91:part==='aclmerge'?17:part==='fwattached'?250:part==='fwother'?249:part==='firewall'?117:part==='guards'?81:part==='waf'?99:part==='routes'?123:part==='weights'?38:part==='tiers'?159:part==='selection'?100:part==='explicit'?32:part==='listeners'?10:part==='contexts'||part==='links'?240:part==='stacks'?64:part==='pairs'||part==='controls'?153:part==='followup'?128:full&&part!=='variants'?(part===6?189:194):100));
   for(const [ordinal,row] of rows.entries()){
    check(Array.isArray(row));
    const [exit,status,code]=row;
    if(full&&status==='MONITOR_WARNING')check(part==='cadence'?ordinal%22===17:part==='probes'?timingWarningCandidate(ordinal):part==='variants'||part==='followup'?ordinal===40:part===2&&[162,163].includes(ordinal));
    if(full&&status==='APM_LOG_WARNING')check(part==='accessprobe'?[19,39,59].includes(ordinal):part===5&&ordinal>=70&&ordinal<=73);
    check(row.length===2&&((exit===0&&(['ACCEPTED','MONITOR_WARNING'].includes(status)||full&&status==='APM_LOG_WARNING'))||
     (exit===1&&['INPUT_REJECTED','SYNTAX_REJECTED'].includes(status))||
     (Number.isInteger(exit)&&exit>=0&&exit<=255&&status==='INCONCLUSIVE'))||
     row.length===3&&exit===1&&status==='MCPD_REJECTED'&&typeof code==='string'&&/^[a-f0-9]{8}$/.test(code));
   }
  }
  check(isDeepStrictEqual(observed,{result:'OBSERVED',status:'HOLD',purpose:full?'ve-full':'ve-cross',...(full?{part}:{}),version:'17.5.1.6',build:'0.0.25',
   started,finished,engine,evidence,profiles,reports:actual,worker:offline.worker,inputs:offline.inputs,predictions:offline.predictions,
   unchanged:true,validationOnly:true,quarantines:2,exclusiveWriterProven:false,serviceRecoveryVerified:false,
   rollbackVerified:false,historicalRecoveryVerified:false,reentryAuthorized:false,deploymentEnabled:false}));
  return observed;
 }
 const expected={result:'OBSERVED',status:'HOLD',purpose:'ve-predictions',version:'17.5.1.6',build:'0.0.25',
  started,finished,engine,evidence,profiles,reports,unchanged:true,validationOnly:true,quarantines:2,
  exclusiveWriterProven:false,serviceRecoveryVerified:false,rollbackVerified:false,
  historicalRecoveryVerified:false,reentryAuthorized:false,deploymentEnabled:false};
 check(isDeepStrictEqual(observed,expected));
 const rows=reports.flatMap(r=>r.rows);
 return {...expected,recordedAt:new Date(finished).toISOString(),batches:rows.length,
  accepted:rows.filter(r=>r.status==='ACCEPTED').length,rejected:rows.filter(r=>r.status==='MCPD_REJECTED').length};
}

// Only accept the controller's separate diagnostic channel. Rebuild the
// expected half of a mismatch from the pinned fixture and never echo stderr.
export function predictionDiagnostic(value){
 const fallback='UNCONFIRMED_MCP_RESPONSE';
 if(typeof value!=='string'||value.length>128)return fallback;
 if(/^(?:OFFLINE_MODEL|PAIR_BASELINE|ENGINE_CHANGED|(?:ASM|APM)_LTM_(?:PAIR_POSTCHECK|TRANSPORT_OR_CAPTURE|INVALID_REPORT))$/.test(value))return value;
 const match=/^(ASM|APM)_LTM_CASE_(10|[0-9])_EXPECTED_(ACCEPTED|MCPD_REJECTED_[a-f0-9]{8})_OBSERVED_(ACCEPTED|MCPD_REJECTED_[a-f0-9]{8}|SYNTAX_REJECTED|INPUT_REJECTED|MONITOR_WARNING|INCONCLUSIVE|UNCONFIRMED)$/.exec(value);
 if(!match)return fallback;
 const [,profile,index,expected,actual]=match;
 const row=expectedPredictions()[profile==='ASM'?0:1].rows[Number(index)];
 if([row.status,...row.codes].join('_')!==expected||expected===actual)return fallback;
 return profile+'_LTM_CASE_'+index+'_EXPECTED_'+expected+'_OBSERVED_'+actual;
}
async function run(setPhase){
 const part=['--full-pairs','--full-controls','--full-stacks','--full-filter','--full-persistence','--full-derived','--full-snat','--full-translations','--full-novel','--full-holdout','--full-repairs','--full-sites','--full-queries','--full-access','--full-accessfix','--full-accessprobe','--full-affinity','--full-dual','--full-edge','--full-private','--full-bindings','--full-sni','--full-tlsstack','--full-tlsfix','--full-hostnames','--full-tlsparent','--full-tlssequence','--full-h2','--full-h2mode','--full-h2router','--full-h2extra','--full-dnswafcustom','--full-iroutes','--full-iroutecustom','--full-gateways','--full-gatewaycustom','--full-vsix','--full-vsixcustom','--full-adminflags','--full-statuswords','--full-httpproxy','--full-httpmore','--full-httpchains','--full-httpoptions','--full-cookiemore','--full-cookielimits','--full-cookieprofile','--full-sourcemore','--full-sourcemask','--full-failmore','--full-failover','--full-methodmore','--full-methodguard','--full-methods','--full-firefix','--full-fireports','--full-dnswaf','--full-fastpath','--full-fpcontrol','--full-ceilings','--full-limits','--full-cadence','--full-probes','--full-health','--full-aclmerge','--full-fwattached','--full-fwother','--full-firewall','--full-guards','--full-waf','--full-routes','--full-weights','--full-tiers','--full-selection','--full-explicit','--full-listeners','--full-contexts','--full-links','--full-constraints','--full-transport','--full-remedies','--full-state','--full-triples',...coverageParts.map(part=>'--full-'+part)].includes(process.argv[2])?process.argv[2].slice(7):
  process.argv[2]==='--full-followup'?'followup':process.argv[2]==='--full-variants'?'variants':/^--full-[0-6]$/.test(process.argv[2])?Number(process.argv[2].at(-1)):undefined;
 const cross=part!==undefined||process.argv[2]==='--cross';
 const [anchor,pins,...sockets]=process.argv.slice(cross?3:2);
 check(process.platform==='linux'&&process.getuid()>0&&process.getuid()===process.geteuid()&&
  process.versions.node.split('.')[0]==='24'&&digest(anchor)&&sockets.length===3&&new Set(sockets).size===3);
 const snapshot=()=>{
  const controller=original();
  check(controller.binding.inventory===anchor&&controller.summary.controllerHolds===0&&controller.summary.quarantined===2);
  const raw=readFileSync(userInfo().homedir+'/.local/state/insight-studio/rc57-incidents/expectations.json');
  check(sha(raw)===anchor);
  const manifest=JSON.parse(raw),host=manifest.targets[0].host;
  check(isIPv4(host)&&/^\/[a-zA-Z0-9_./-]+$/.test(pins)&&sha(readFileSync(pins))===manifest.pins);
  const sessions=sockets.map(path=>{
   const st=lstatSync(path,{bigint:true});
   check(realpathSync(path)===path&&st.isSocket()&&st.uid===BigInt(process.getuid())&&(st.mode&0o077n)===0n);
   return [st.dev,st.ino];
  });
  check(new Set(sessions.map(id=>id.join('/'))).size===3);
  return {controller,host,sessions,engine:engineDigest()};
 };
 const before=snapshot(),{host,engine}=before;
 setPhase('CONTROLLER_PROCESS');
 let offline=null;
 if(part!==undefined){
  const {fullForecast}=await import('../test/rc88-full-trial.mjs');
  offline=await fullForecast(part);
 }else if(cross){
  const {forecasts,inputDigest}=await import('../test/rc88-cross-trial.mjs');
  offline={...await forecasts(),inputs:inputDigest()};
 }
 const sent=Date.now();
 const child=spawnSync(process.execPath,['test/ve-protocol.mjs','root',host,pins,(part!==undefined?'full-rc88-'+part+'@':cross?'cross-rc88@':'predictions-rc88@')+host,...sockets,anchor],
  {cwd:fileURLToPath(new URL('../',import.meta.url)),env:{PATH:'/usr/bin:/bin',STUDIO_PREDICTION_DIAGNOSTIC:'3'},input:predictionRequest(cross,part),
   encoding:'utf8',timeout:1850000,maxBuffer:65536,stdio:['pipe','pipe','ignore','pipe']});
 check(!child.error&&child.status===0);
 setPhase('CONTROLLER_CHANGED_OR_UNAVAILABLE');
 check(isDeepStrictEqual(snapshot(),before));
 const diagnostic=child.output[3];
 setPhase(part!==undefined&&/^FULL_[A-Z0-9_]{1,80}$/.test(diagnostic)?diagnostic:predictionDiagnostic(diagnostic));
 check(child.output[3]==='');
 if(part!==undefined)setPhase(child.stdout.includes('"isError":true')?'PROTOCOL_FAILURE':'RECEIPT_SCHEMA');
 return predictionReceipt(child.stdout,sent,Date.now(),engine,offline);
}

let phase='CONTROLLER_INPUTS';
if(import.meta.main)try{
 console.log(JSON.stringify(await run(value=>{phase=value})));
}catch{
 console.error('Prediction comparison incomplete ('+phase+'). Keep both holds and inspect the attended session.');
 process.exitCode=1;
}
