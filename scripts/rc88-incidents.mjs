// Attended controller entry point. The browser never receives SSH sessions,
// journal paths, policy bytes, raw broker replies or signing material.
import {spawnSync} from 'node:child_process';
import {readFileSync,lstatSync,realpathSync} from 'node:fs';
import {userInfo} from 'node:os';
import {isIPv4} from 'node:net';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {isDeepStrictEqual} from 'node:util';
import {original,diagnoseAdmission} from './rc88-admission.mjs';
import {withControllerLock} from '../lib/rc88-controller-lock.mjs';
import {assessManagementAccess} from '../lib/rc88-management-access.mjs';
import {installedBroker} from '../lib/disposition-broker.mjs';

const check=v=>{if(!v)throw Error('Incident review incomplete')};
const digest=b=>createHash('sha256').update(b).digest('hex');
const name='bigip_lab_disposition_rc65';
const hold={status:'HOLD',historicalRecoveryVerified:false,exclusiveWriterProven:false,
 reentryAuthorized:false,deploymentEnabled:false};

export async function inspectIncidents(read=original,open=installedBroker){
 const before=read();
 return withControllerLock(before.path,()=>{
  check(isDeepStrictEqual(before,read()));
  const access=assessManagementAccess(read,open);
  const archive=access.preflightBound?diagnoseAdmission(read,open).reason:'NOT_CHECKED';
  check(isDeepStrictEqual(before,read()));
  const {quarantined,dispositions,recovery}=before.summary;
  check(quarantined===2&&[0,1].includes(dispositions));
  return {...hold,quarantined,dispositions,missingPlans:recovery.missingPlans,
   localLock:'SAMPLED_AND_RELEASED',management:access.reason,archive};
 });
}

export function confirmRetirement(output){
 const frames=output.trimEnd().split('\n').map(line=>JSON.parse(line));
 check(isDeepStrictEqual(frames.map(x=>x.id),[0,2,3])&&frames.every(x=>x.jsonrpc==='2.0'&&!x.error));
 const [init,list,call]=frames.map(x=>x.result);
 check(init.protocolVersion==='2025-11-25'&&list.tools.length===1&&list.tools[0].name===name&&
  isDeepStrictEqual(list.tools[0].inputSchema,{type:'object',properties:{},additionalProperties:false}));
 check(call.isError===false&&call.content.length===1&&call.content[0].type==='text');
 check(isDeepStrictEqual(JSON.parse(call.content[0].text),{result:'INSPECTED',status:'RETIRED_UNVERIFIED',
  historicalRecoveryVerified:false,reentryAuthorized:false,deploymentEnabled:false}));
}

async function retire([anchor,pins,...sessions]){
 const {binding,summary}=original();
 check(summary.dispositions===0&&summary.controllerHolds===0&&binding.inventory===anchor);
 check(assessManagementAccess(original).preflightBound);
 const raw=readFileSync(userInfo().homedir+'/.local/state/insight-studio/rc57-incidents/expectations.json');
 check(digest(raw)===anchor);
 const manifest=JSON.parse(raw),host=manifest.targets[0].host;
 check(isIPv4(host)&&digest(readFileSync(pins))===manifest.pins);
 check(sessions.length===3&&new Set(sessions).size===3);
 for(const path of sessions){
  const st=lstatSync(path);
  check(realpathSync(path)===path&&st.isSocket()&&st.uid===process.getuid()&&(st.mode&0o077)===0);
 }
 const input=[['initialize',{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'studio-incidents',version:'88'}}],
  ['notifications/initialized',{}],['tools/list',{}],['tools/call',{name,arguments:{}}]]
  .map(([method,params],i)=>JSON.stringify({jsonrpc:'2.0',...(i===1?{}:{id:i}),method,params})).join('\n')+'\n';
 // ve-protocol owns the directory lock across inspection, signatures and commit.
 const run=spawnSync(process.execPath,['test/ve-protocol.mjs','root',host,pins,'disposition-rc65@'+host,...sessions,anchor],
  {cwd:fileURLToPath(new URL('../',import.meta.url)),input,encoding:'utf8',maxBuffer:65536,timeout:150000});
 check(run.status===0&&!run.error);
 confirmRetirement(run.stdout);
 const report=await inspectIncidents();
 check(report.dispositions===1&&report.archive==='ARCHIVE_MATCH_ONLY_FRESH_REVIEW_REQUIRED');
 return {...report,outcome:'RETIRED_UNVERIFIED'};
}

if(import.meta.main){
 const [action,...params]=process.argv.slice(2);
 try{
  check(process.platform==='linux');
  const enterprise=params.length===1&&params[0]==='--enterprise';
  check(action==='check'&&(!params.length||enterprise)||action==='retire-unverified'&&params.length===5);
  if(action==='check'&&!enterprise){
   const {withStudioReservation}=await import('../lib/rc91-studio-policy.mjs');
   const result=await withStudioReservation('local-check',()=>{
    const {quarantined,dispositions,recovery}=original().summary;
    return {...hold,quarantined,dispositions,missingPlans:recovery.missingPlans,
     authorization:'STUDIO_OPERATOR',independentApprovalRequired:false,localLock:'SAMPLED_AND_RELEASED'};
   });
   console.log(JSON.stringify(result));
  }else console.log(JSON.stringify(enterprise?await inspectIncidents():await retire(params)));
  process.exitCode=1; // Both outcomes retain the write hold.
 }catch(error){
  const reason=action==='check'?(error.code==='STUDIO_CONTROLLER_BUSY'?'CONTROLLER_BUSY':'ORIGINAL_CONTROLLER_UNCONFIRMED'):
   'UNCONFIRMED_CHECK_BOTH_STORES_BEFORE_RETRY';
  console.log(JSON.stringify({...hold,reason}));
  process.exitCode=2;
 }
}
