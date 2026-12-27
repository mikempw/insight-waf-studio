// Attended controller command. No saved files, key bytes or private hashes
// cross the MCP interface. The fixed operation has no tool arguments.
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {userInfo} from 'node:os';
import {readFileSync,fstatSync} from 'node:fs';
import {isIPv4} from 'node:net';
import {original} from './rc88-admission.mjs';
import {sha} from '../lib/rc88-saved-config.mjs';
import {request88,response88} from './rc88-recheck.mjs';
import {studioEnrolled} from '../lib/rc91-studio-policy.mjs';
const check=ok=>{if(!ok)throw Error('Recovery inspection incomplete')};

if(import.meta.main)try{
 const args=process.argv.slice(2);
 const maintenance=new Map([['--service-check','servicecheck-rc94'],['--grow-copy','growcopy-rc94'],['--grow-original','groworiginal-rc94'],['--check-copy','checkcopy-rc94'],['--check-original','checkoriginal-rc94'],['--appdata','appdata-rc93'],['--return-ssl','return114-rc92'],['--copy-capacity','trial124-rc92'],['--postcapture','postcapture-rc91'],['--postcompare','postcompare-rc91'],['--postssl','postssl-rc91'],['--postheld','postheld-rc91'],['--postfixes','postfixes-rc91'],['--postcapacity','postcapacity-rc91'],['--postprovision','postprovision-rc91']]);
 const scope=maintenance.get(args[0])??(args[0]==='--inspect-disk'?'diskread-rc91':args[0]==='--check-capacity'?'capacitycheck-rc91':args[0]==='--check-provision'?'provisioncheck-rc91':args[0]==='--read-reviews'?'reviewlist-rc91':args[0]==='--verify-recovery'?'diskcheck-rc91':args[0]==='--requalify'?'requalify-rc91':args[0]==='--capture'?'capture-rc91':args[0]==='--compare'?'compare-rc91':'recovery-rc91');
 const extra=scope==='diskcheck-rc91'||scope==='postcapture-rc91';
 if(scope!=='recovery-rc91')args.shift();
 const trial=scope==='requalify-rc91'||scope==='diskcheck-rc91';
 const [receipt,anchor,pins,...sockets]=args;
 check(process.platform==='linux'&&process.getuid()>0&&sockets.length===3&&studioEnrolled()&&
  fstatSync(3).isFIFO()&&(!extra||fstatSync(4).isFIFO())&&original().binding.inventory===anchor);
 const raw=readFileSync(userInfo().homedir+'/.local/state/insight-studio/rc57-incidents/expectations.json');
 check(sha(raw)===anchor);
 const {targets,pins:expected}=JSON.parse(raw),host=targets[0].host;
 check(isIPv4(host)&&sha(readFileSync(pins))===expected);
 const started=Date.now();
 const run=spawnSync(process.execPath,['test/ve-protocol.mjs','root',host,pins,scope+'@'+host,...sockets,anchor,receipt],
  {cwd:fileURLToPath(new URL('../',import.meta.url)),input:request88(scope),encoding:'utf8',
   stdio:['pipe','pipe','inherit',3,...(extra?[4]:[])],maxBuffer:32768,timeout:scope==='postheld-rc91'?10800000:['trial124-rc92','postfixes-rc91','postprovision-rc91','postcapacity-rc91','capacitycheck-rc91','provisioncheck-rc91','diskcheck-rc91'].includes(scope)?2400000:trial||scope==='reviewlist-rc91'?1200000:540000});
 check(!run.error&&run.status===0);
 const result=response88(scope,run.stdout);
 check(result.started>=started&&result.finished<=Date.now()&&result.byteRestoreChecked===true&&
  result.profiles.map(p=>p.modules).join('/')==='asm,ltm/apm,ltm');
 if(scope==='capture-rc91')check(result.checkpoint?.action==='CAPTURED'&&result.checkpoint.comparison==='PENDING');
 if(scope==='compare-rc91')check(result.checkpoint?.action==='COMPARED'&&['MATCH','DRIFT'].includes(result.checkpoint.comparison));
 if(['capacitycheck-rc91','provisioncheck-rc91'].includes(scope)){
  const {verifyProvisionResult}=await import('../test/rc91-provision-check.mjs');
  verifyProvisionResult(result,scope==='capacitycheck-rc91');
 }
 if(scope==='servicecheck-rc94'){
  const {verifyServiceCheck}=await import('../test/rc94-service-check.mjs');
  verifyServiceCheck(result);
 }else if(scope.endsWith('-rc94')){
  const {verifyStorage}=await import('../test/rc94-storage.mjs');
  verifyStorage(result,scope.split('-')[0]);
 }
 if(scope==='appdata-rc93'){
  const {verifyAppdata}=await import('../test/rc93-appdata.mjs');
  verifyAppdata(result);
 }
 if(scope==='return114-rc92'){
  const {verifyReturn}=await import('../test/rc91-maintenance.mjs');
  verifyReturn(result);
 }
 if(scope==='trial124-rc92'){
  const {verifyCopy}=await import('../test/rc91-maintenance.mjs');
  verifyCopy(result);
 }
 if(scope.startsWith('post')){
  const {verifyMaintenance}=await import('../test/rc91-maintenance.mjs');
  verifyMaintenance(result,scope.split('-')[0]);
 }
 if(scope==='diskread-rc91'){
  const {verifyDiskListing}=await import('../test/rc91-local-admission.mjs');
  verifyDiskListing(result);
 }
 if(scope==='reviewlist-rc91'){
  const {verifyReviewListing}=await import('../test/rc91-local-admission.mjs');
  verifyReviewListing(result);
 }
 if(trial){
  const {verifyLocalResult}=await import('../test/rc91-local-admission.mjs');
  verifyLocalResult(result);
  const {verifyChecklist}=await import('../lib/rc88-sandbox-progress.mjs');
  verifyChecklist(result,scope==='diskcheck-rc91');
 }
 console.log(JSON.stringify(result));
 process.exitCode=trial?0:1;
}catch{
 console.error('HOLD. Recovery inspection incomplete. Retain both quarantines and the original backups.');
 process.exitCode=2;
}
