import {veReleaseEvidence} from '../lib/ve-release-evidence.mjs';
import {serviceQualification,inverseQualification,cleanupQualification} from '../lib/service-qualification.mjs';
import {assessPairedRun,checkWorkflows} from '../lib/rc94-results.mjs';
import {assessHaContinuity} from '../lib/ha-continuity.mjs';
import {inspectJournal} from '../lib/journal-integrity.mjs';
// Read-only diagnostic. A successful lab observation never grants deployment.
// Exit 1 for known blockers, 2 for unreadable evidence or invalid arguments.
import {createHash} from 'node:crypto';
import {readFileSync, lstatSync} from 'node:fs';
import {isAbsolute} from 'node:path';
import {DatabaseSync} from 'node:sqlite';

// Pin the historical inputs to the reviewed tree. These checks catch changed
// fixtures, but do not authenticate an observer or replace independent review.
const snapshots = {
  'test/rc94-ve-transactions.json':'2a26de558c7db8c1914d23b90c72940299f346278926b2adc8485807649971f6',
  'test/rc94-ve-ha-repeat.json':'81c04741df05edfa686c76cda60ece827e50ba6f99c03c6de2d1ab37339c6fe3',
  'test/rc94-ve-handoffs.json':'28d8f6d5c8be281bdfbe3859155802e5efe23571ea998e5983df0c38c7289405',
  'test/rc94-ve-workflows.json':'f885a198047bc6442a371c0887812452ca997900ef037a164c5929c69ee17ea8',
  'test/rc94-ve-committed.json':'a37fae8e197233c013c32ce8d7dbdb3b2125c9eef061177c9a99047b4685a17f',
  'test/rc91-ve-recheck.json': '715b4b7d2c8fb04360509c836080432b35ec160fd1e5b9c2dd60d0d219a99d91',
  'test/rc91-ve-reviews.json': 'c5fab93b2aabdf4bdc2e9cd451c8c3ad1578753fba9fec9d9d497a3890fb12a6',
  'test/rc91-ve-ltm.json': '12febd6abed7005470a2f35ec43f2ad11dbc40a1952d1c4758489af847060a42',
  'test/rc91-ve-baseline.json': '3e1a2c0d197ad08be9982e10e899df36a91b560611dbb6fcc593af9936dd6d4c',
  'test/rc91-ve-merge.json': '5fb7177e3bd758b86d0f763c83f32463d08557a5731f0b54625e0d1c45009a6b',
  'test/rc91-ve-priority.json': 'f001a47d384cacb6b8b54be262c62b3f4c39964b7acbff794494b222951e1131',
  'test/rc88-rollback-recheck.json': '7282ecb1690170c54cb6ff9befbea86e5ca9978e48395ec6595ded8259c730a7',
  'test/rc88-ve-parity.json': '301c91d0ebeb1415bbdce681dd6d11bcb876a9cb24d94ae58ea9c1c56ae7214f',
  'test/rc88-ve-repeat.json': '742c6dc4b08073550e1e883286f8c2f2fe0ece7023e3e29a23ea3e26460e12e0',
  'test/rc88-baseline-repeat.json': '3ff881ef650a76708660b4b48e462086c5ca4a252e08740579d07bf015e2767e',
  'test/rc88-baseline-live.json': 'ececb6c2c0b6fa08808589cf5e671ebe20cabb891da7c6b76abdc7b09ee21f1e',
  'test/rc88-ve-live.json': '4b902d59ecb69d42e0238e91ff1515e7c0812723edf956d2443373015bd90e70',
  'test/rc88-access-live.json': '4c7097dba2efaf7a335f40afdebadfd412fa18643eb455a6eba6b8c614ee0910',
  'test/rc88-repeat.json': '74ca6449279d6cf7abe86a2100a4e9f95707db416a19676e8f7ccfd578a66e7d',
  'test/rc88-live.json': 'aaf9924fc54e66cb90239d27dfeacec457b2a23d879772f25e2aa29f50984c7b',
  'test/rc87-live.json': '9b90ab899b29c9dbc40f1c4038c8f13e17b53921dc3956fe1c52f7c8d5eaddf6',
  'test/rc86-live.json': 'b9de43b44b057ec111419b5d90a3786bc73f87cf45a93f5ca11cdb40be007846',
  'test/rc82-live.json': '266ba045461579d8112ebedb7e7797e6ed36b0777c3a97f0cc17b2108c826a21',
  'test/rc81-live.json': '2cd5dbb75ca72bf64b1882642ac6d989426ab4a150b025e2e015500bb9ec08d0',
  'test/rc80-live.json': '6fe7904595c1eb827f2631527fbba0c764b0dc6e9418c1c59a60ae24c0606701',
  'test/rc77-live.json': '21cea2705cb6fddf41aaa5e08b64b9914b842453ab25ddae8fb9eeba7067a120',
  'test/rc74-live.json': '11497dd837532c1d4541d0ffddb03fd289b39c16e057c0515059b7aa1d904056',
  'test/rc73-live.json': '0f1aaed9cb68237f3e72cd2c43fed27dc98e2bcb76fddf7f5cac5d8320918280',
  'test/rc72-live.json': '81880b3ea345d0ee10f4ea8f3c75b8c2be3b73e568cc2e4b0f2c7c81f39f4d11',
  'test/rc72-controller.json': 'f1393439ef26d3b655769ffa0b827b7a7ce9d6b17448fe09ad1fe80e434b7539',
  'test/rc70-live.json': '4e89077c2b4118627481c52cdd69b8b60d83e4849f0ff15911582b75b94b78bc',
  'test/rc65-live.json': 'ae8df91dd67df5b63f50288dc9eaf9f9675ccce046507da802a8939bf7990c6a',
  'test/rc64-live.json': '42f06c4043fff8adf46b4fa9ba579fde0989169915c56b1a8ab0c9025fe6ecdb',
  'test/rc50-live.json': '4decc0a5568a43953a13781463646dc45659ed0e449f8fa2412b9c1ac4c39e43',
  'test/rc63-live.json': 'bb8e6b931f66892af6daf0a9b304c4cdfa2cc901965b35f6a4be7621114fd4bc',
  'test/rc61-live.json': 'bef8ba717fbb872498f13e8ec572e495e30905c7c84e70574ee6889f07bb8cb0',
  'test/rc60-live.json': '6edfbfcabfe2d32deccf8775ef0c8aec556387451254667fb6e4f7b66f4fb013',
  'test/rc58-live.json': '6c00b625c01b8715370e1d2d8753e4f9917235a5b755365ae8f0bd17efa06739',
  'test/rc52-live.json': '935bd2ba44a5d4d710a421c58e3d8f2592317b8364b26e8d649f06debf20a5c5',
  'test/rc54-live.json': '496fc487f362f4c8c2892ca489454fcdcce518da58d015021fdca594052a115a',
  'RC56.md': '111591a216d62b847c8d4c6d7845d944c4cdd41187575c5dc1cb04627d7d2c89'
};

function summary(path) {
  if (!isAbsolute(path) || !lstatSync(path).isFile()) throw Error();
  const db = new DatabaseSync(path,{readOnly:true});
  try {
    db.exec('PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; BEGIN');
    const {controllerHolds,dispositions}=inspectJournal(db);
    const counts=db.prepare(`SELECT count(*) AS total,
      count(*) FILTER (WHERE state='QUARANTINED') AS quarantined,
      count(*) FILTER (WHERE state='APPROVED') AS queued,
      count(*) FILTER (WHERE state NOT IN
        ('APPROVED','CANCELLED','VERIFIED','RECOVERED_FAILURE')) AS pending
      FROM rehearsals`).get();
    return {status:'OBSERVED',...counts,dispositions,controllerHeld:controllerHolds>0};
  } finally {db.close()}
}

// These are outstanding release requirements, separate from device history.
const requirements = {
  recovery:'Verify lost-key handling and live recovery after controller loss.',
  continuity:'Verify service recovery, stable peer roles and session retention where mirroring is required.',
  rollback:'Test full restoration per operation, including first-use Analytics and SSLO.',
  adapter:'Verify the production MCP adapter and exclusive lock ownership.',
  identities:'Verify customer authentication, authorization, configured review rules and audit controls.',
  fleet:'Demonstrate recovery across multiple hosts and shared storage failure.',
  git:'Qualify customer Git approvals, drift detection and recovery references.',
  operations:'Verify installation, upgrades, backups and disaster recovery.',
  security:'Verify the security controls of the candidate release.'
};
const report = {
  schema:1, status:'BLOCKED', deploymentEnabled:false, productionReady:false,
  scope:{version:'17.5.1.6',build:'0.0.25',exercise:'Fixed lab LTM pool priority edit',qualifiedOperations:[]},
  evidence:[], historical:{}, journal:{status:'NOT_INSPECTED'},
  blockers:Object.entries(requirements).map(([id,action])=>({id,action})),errors:[]
};

let httpHistory,generatedCleanup;
for (const [source,sha256] of Object.entries(snapshots)) {
  try {
    const raw=readFileSync(new URL('../'+source,import.meta.url),'utf8').replaceAll('\r\n','\n');
    if (createHash('sha256').update(raw).digest('hex')!==sha256) throw Error();
    if(source==='test/rc94-ve-transactions.json'){
      const rows=JSON.parse(raw);
      if(!rows.every(r=>r.transaction==='TMSH_PTY'&&r.writerLock==='STUDIO'))throw Error();
      report.historical.transactions94=checkWorkflows(rows);
    }else if(source==='test/rc94-ve-ha-repeat.json'){
      const runs=JSON.parse(raw);
      if(runs.map(r=>r.name).join(',')!=='planned,aligned,takeover'||
        !runs.every(r=>Array.isArray(r.faults))||!runs[2].patientConnection)throw Error();
      report.historical.haRepeat94=runs.map(r=>({name:r.name,...assessPairedRun(r)}));
    }else if(source==='test/rc94-ve-handoffs.json'){
      const runs=JSON.parse(raw);
      if(runs.map(r=>r.name).join(',')!=='planned,mirrored,automatic,aligned,takeover')throw Error();
      report.historical.ha94=runs.map(r=>({name:r.name,...assessPairedRun(r)}));
    }else if(source==='test/rc94-ve-workflows.json'){
      report.historical.workflows94=checkWorkflows(JSON.parse(raw));
    }else if(source==='test/rc94-ve-committed.json'){
      const {rows}=JSON.parse(raw);
      if(rows.length!==2||rows[0].finished>=rows[1].started||rows[1].finished>Date.now()||
       !rows.every((r,i)=>r.modules===['asm,ltm','apm,ltm'][i]&&r.version===report.scope.version&&
        r.build===report.scope.build&&r.outcome==='REHEARSED'&&r.rollbackVerified&&r.serviceRecoveryVerified&&
        r.restored&&r.managementRestored&&!r.validationOnly&&!r.productionApproved&&!r.deploymentEnabled&&
        ['BEFORE','CHANGED','REVERTED'].every((phase,j)=>r.samples[phase].slice(-2).join('')==='ABA'[j].repeat(16))))throw Error();
      report.historical.rc94={scope:'qa_origin/priority/5-15-5',profiles:rows.map(r=>r.modules),
       recordedAt:new Date(rows[1].finished).toISOString(),committedRollbackVerified:true,
       liveServiceRecoveryVerified:true,productionApproved:false,validationOnly:false};
    }else if(source==='test/rc91-ve-recheck.json'){
      report.historical.rc91recheck=JSON.parse(raw);
    }else if(source==='test/rc91-ve-reviews.json'){
      report.historical.rc91reviews=JSON.parse(raw);
    }else if(source==='test/rc91-ve-ltm.json'){
      const observed=JSON.parse(raw);
      const negativeControls=observed.rejected.flat().length;
      report.historical.rc91ltm={...observed,recordedAt:new Date(observed.finished).toISOString(),
        batches:observed.perProfile*observed.profiles.length-negativeControls,negativeControls};
    }else if(source==='test/rc91-ve-baseline.json'){
      report.historical.rc91baseline=JSON.parse(raw);
    }else if(source==='test/rc91-ve-merge.json'){
      report.historical.rc91merge=JSON.parse(raw);
    }else if(source==='test/rc91-ve-priority.json'){
      const {pair,settings,...summary}=JSON.parse(raw);
      // Do not expose the inventory listings in a release report.
      const {listings,...platform}=settings;
      report.historical.rc91priority={...summary,pair,platform};
    }else if(source==='test/rc88-baseline-repeat.json'){
      report.historical.rc88baselineRepeat=JSON.parse(raw);
    }else if(source==='test/rc88-ve-repeat.json'){
      report.historical.rc88veRepeat=JSON.parse(raw);
    }else if(source==='test/rc88-ve-parity.json'){
      report.historical.rc88parity=JSON.parse(raw);
    }else if(source==='test/rc88-baseline-live.json'){
      report.historical.rc88baseline=JSON.parse(raw);
    }else if(source==='test/rc88-ve-live.json'){
      report.historical.rc88ve=JSON.parse(raw);
    }else if(source==='test/rc88-access-live.json'){
      const {recordedAt,batches,negativeControls,validationOnly,quarantines,rollbackVerified,reentryAuthorized,deploymentEnabled}=JSON.parse(raw);
      report.historical.rc88access={recordedAt,batches,negativeControls,validationOnly,quarantines,rollbackVerified,reentryAuthorized,deploymentEnabled};
    }else if(source==='test/rc88-repeat.json'){
      const {recordedAt,batches,negativeControls,validationOnly,quarantines,rollbackVerified,reentryAuthorized,deploymentEnabled}=JSON.parse(raw);
      report.historical.rc88repeat={recordedAt,batches,negativeControls,validationOnly,quarantines,rollbackVerified,reentryAuthorized,deploymentEnabled};
    }else if(source==='test/rc88-live.json'||source==='test/rc88-rollback-recheck.json'){
      const {pair,settings,...summary}=JSON.parse(raw);
      report.historical[source==='test/rc88-live.json'?'rc88':'rc88rollback']={...summary,profiles:pair.profiles,serviceBatches:pair.batches,
       platformBatches:settings.report.accepted.length,serviceSuites:pair.suites,platformReport:settings.report};
    }else if(source==='test/rc87-live.json'){
      const {checks,firstRun,...summary}=JSON.parse(raw);
      report.historical.rc87=summary;
    }else if(source==='test/rc86-live.json'){
      const {review,...summary}=JSON.parse(raw);
      const {rows,...checks}=review;
      report.historical.rc86={...summary,review:checks};
    }else if(source==='test/rc82-live.json'){
      report.historical.rc82=JSON.parse(raw);
    }else if(source==='test/rc81-live.json'){
      report.historical.rc81=JSON.parse(raw);
    }else if(source==='test/rc80-live.json'){
      report.historical.rc80=JSON.parse(raw);
    }else if(source==='test/rc77-live.json'){
      report.historical.rc77=JSON.parse(raw);
    }else if(source==='test/rc74-live.json'){
      const {profiles,status,unchanged}=JSON.parse(raw);
      report.historical.rc74={profiles,status,unchanged};
    }else if(source==='test/rc73-live.json'){
      const {profiles,status,unchanged}=JSON.parse(raw);
      report.historical.rc73={profiles,status,unchanged};
      report.blockers.push({id:'historical_drift',action:'Reconcile the ASM/LTM update check failure with the original inventory. Confirm approved DNS and update connectivity independently. Preserve the raw comparison.'});
    }else if(source==='test/rc72-live.json'){
      generatedCleanup=JSON.parse(raw);
    }else if(source==='test/rc72-controller.json'){
      report.historical.rc72=cleanupQualification(generatedCleanup,JSON.parse(raw));
    }else if(source==='test/rc65-live.json'){
      const {assessment,availability,matchedDevices,historicalBaselineMatched,unchanged}=JSON.parse(raw);
      report.historical.rc65={assessment,availability,matchedDevices,historicalBaselineMatched,unchanged};
    }else if(source==='test/rc64-live.json'){
      const {assessment,matchedDevices,historicalBaselineMatched,unchanged}=JSON.parse(raw);
      report.historical.rc64={assessment,matchedDevices,historicalBaselineMatched,unchanged};
    }else if(source==='test/rc50-live.json'){
      httpHistory=JSON.parse(raw);
    } else if(source==='test/rc70-live.json'){
      report.historical.rc70=inverseQualification(JSON.parse(raw));
    } else if(source==='test/rc63-live.json'){
      report.historical.rc63=serviceQualification(JSON.parse(raw),httpHistory);
    } else if (source==='test/rc52-live.json') {
      const {ha,crash,sessions}=JSON.parse(raw);
      report.historical.rc52={continuity:assessHaContinuity(ha),
        attempts:ha.duringPause.length, failedAttempts:[...ha.duringPause].filter(x=>x==='X').length,
        heartbeatGapSeconds:ha.heartbeatGapSeconds,resumeRoles:ha.resumeRoles,
        crash:crash.rows[0].result,sessions:sessions.map(({scenario,result})=>({scenario,result}))
      };
    } else if (source==='test/rc54-live.json') {
      const rows=JSON.parse(raw);
      report.historical.rc54={validationOnlyBatches:rows.reduce((n,row)=>n+row.checks,0),
        modules:rows.map(row=>row.modules),rollbackVerified:rows.every(row=>row.rollbackVerified)};
    } else if(source==='test/rc61-live.json'){
      const {matchedDevices,historicalBaselineMatched,quarantines,exclusiveWriterProven,decision}=JSON.parse(raw);
      report.historical.rc61={matchedDevices,historicalBaselineMatched,quarantines,exclusiveWriterProven,decision};
    } else if(source==='test/rc60-live.json'){
      const rows=JSON.parse(raw);
      report.historical.rc60={
        forward:rows.reduce((n,r)=>n+r.forward,0),combined:rows.reduce((n,r)=>n+r.combined,0),
        explicitTagControls:rows.filter(r=>r.explicitTag==='TAG_01070061').length,
        modules:rows.map(r=>r.modules),unchanged:rows.every(r=>r.unchanged===true),
        validationOnly:true,rollbackVerified:false
      };
    } else if(source==='test/rc58-live.json'){
      const {matchedDevices,unchanged,configuredObjects,runtimeObjects,decision}=JSON.parse(raw);
      report.historical.rc58={matchedDevices,unchanged,configuredObjects,runtimeObjects,decision};
    } else {
      report.historical.rc56={holdsAtReportTime:2,signedRecovery:false};
    }
    report.evidence.push({source,sha256});
  } catch {report.errors.push({id:'invalid_snapshot',source})}
}
if(!report.errors.length){
  try{report.veEvidence=veReleaseEvidence(report.historical)}
  catch{report.errors.push({id:'inconsistent_ve_evidence'})}
}
const args=process.argv.slice(2);
// Keep the RC diagnostics for fleets and historical journal consumers.
// A single-device decision never inherits a fleet or HA continuity gate.
if(args.length===0){
 const {productReport}=await import('../lib/live-qualification.mjs');
 const fixed=productReport();
 const {planQualification}=await import('../lib/plan-qualification.mjs');
 const verified=planQualification();
 const product=process.platform==='win32'?{
  version:fixed.version,status:verified?'READY':'HOLD',productionReady:verified,deploymentEnabled:verified,
  scope:{version:'17.5.1.6',build:'0.0.25',ha:'Standalone',qualifiedOperations:[]},
  blockers:[],targetAuthorized:false,operatorCommand:'Launch Studio.cmd'
 }:fixed;
 const {catalog,contract}=await import('../public/change-wizard.mjs');
 const {extendedRow}=await import('../lib/scoped-model106.mjs');
 const {extendedSamples,additionalSamples,moduleSamples,moduleScoped}=await import('../public/extended-operations.mjs');
 const {requireExtendedQualification}=await import('../lib/extended-qualification.mjs');
 const standalone=[...extendedSamples,...additionalSamples,...moduleSamples].flatMap(command=>{
  const row=extendedRow(command);
  try{
   requireExtendedQualification([row]);
   return [{module:row.module,task:row.task}];
  }catch{return []}
 });
 product.studioTransactions={
  installationVerified:verified,targetAuthorized:false,
  scope:'Typed standalone transactions on TMOS 17.5.1.6 build 0.0.25',
  tasks:catalog.flatMap(([id,,...tasks])=>tasks.filter(task=>contract(id,task).validation!=='intent only')
   .map(task=>({module:id,task}))).concat({module:'ltm',task:'Pool member priority'},standalone),
  singleOperationOnly:standalone,
  moduleProfile:{active:['afm','asm','avr','gtm','ltm'],level:'nominal',operations:standalone.filter(({module,task})=>moduleScoped(module,task)),
   limitation:'Single object per review. Test application behavior and all remote dependencies independently.'},
  workflow:'Sign in on the enrolled controller and select Check on enrolled BIG-IP. See STUDIO-DEPLOYMENT.md.',
  exclusions:['Arbitrary TMSH','Merges','Policy publication','HA or fleet','Startup configuration']
 };
 product.scope.operator=process.platform==='win32'?'Windows controller. See studioTransactions for supported tasks.':
  'Original fixed command only. See studioTransactions for the connected application.';
 // Check files only. The authenticated status tool checks the running worker.
 product.studioTransactions.runtimeVerified=false;
 try{
  const {verifyBinary}=await import('../delivery/binary.mjs');
  const {verifyPostgres}=await import('../delivery/postgres.mjs');
  verifyBinary();
  verifyPostgres();
  product.studioTransactions.runtimeVerified=true;
 }catch{
  product.blockers.push('Prepare the pinned Temporal Server, SQL tool and PostgreSQL runtime for this platform.');
  product.deploymentEnabled=false;
  product.productionReady=false;
  product.status='HOLD';
 }
 const {paired106}=await import('./qualification-106.mjs');
 const {pairedGroups107,pairedFiles107,pairedAttachmentGroup107}=await import('./paired-groups107.mjs');
 product.studioTransactions.fixed107=pairedGroups107();
 if(!product.studioTransactions.fixed107.verified){
  product.blockers.push('Restore the seven exact VE proposals, their wizard selections and paired rollback evidence.');
  product.deploymentEnabled=false;
  product.productionReady=false;
  product.status='HOLD';
 }
 const attachment=pairedAttachmentGroup107();
 product.studioTransactions.attachment107=attachment;
 if(attachment.status==='HOLD'){
  product.blockers.push('Restore the fixed iRule attachment selection, exact service profiles and paired rollback evidence.');
  product.deploymentEnabled=false;
  product.productionReady=false;
  product.status='HOLD';
 }
 const files=pairedFiles107();
 product.studioTransactions.files107=files;
 if(files.verified){
  product.studioTransactions.exclusions=product.studioTransactions.exclusions.map(item=>item==='Merges'?'Arbitrary merge files':item);
 }else if(files.status==='HOLD'){
  product.blockers.push('Restore the enabled fixed file selections, exact VE profiles and paired rollback evidence.');
  product.deploymentEnabled=false;
  product.productionReady=false;
  product.status='HOLD';
 }
 product.studioTransactions.extendedTrialsVerified=standalone.length===18&&extendedSamples.length===5&&additionalSamples.length===5&&
  moduleSamples.length===8&&new Set(standalone.map(r=>r.module+'/'+r.task)).size===18;
 if(!product.studioTransactions.extendedTrialsVerified){
  product.blockers.push('Restore the verified 1.06 single-operation transcript.');
  product.deploymentEnabled=false;
  product.productionReady=false;
  product.status='HOLD';
 }
 product.studioTransactions.pairedTrialsVerified=paired106();
 if(!product.studioTransactions.pairedTrialsVerified){
  product.blockers.push('Restore the original seven Studio 1.06 evidence files.');
  product.deploymentEnabled=false;
  product.productionReady=false;
  product.status='HOLD';
 }
 if(!product.studioTransactions.installationVerified){
  product.blockers.push('Verify the Studio transaction adapter, paired service evidence and Rust engine.');
  product.deploymentEnabled=false;
  product.productionReady=false;
  product.status='HOLD';
 }
 // The paired model corpus must be intact. Historical incidents and the
 // quality of an optional HA handoff remain separate from this scope.
 const required=Object.keys(snapshots).filter(s=>/^test\/rc(88|91)-/.test(s));
 const valid=required.every(s=>report.evidence.some(e=>e.source===s));
 if(!valid||report.errors.some(e=>e.id==='inconsistent_ve_evidence')){
  product.productionReady=false;
  product.deploymentEnabled=false;
  product.status='HOLD';
  product.blockers.push('Paired model comparison evidence is missing or inconsistent.');
 }
 if(report.veEvidence){
  const {acceptedExecutions,expectedRejections,offlineReplayed,offlineReview,invalidInverseBlocked}=report.veEvidence;
  product.recordedComparisons={acceptedExecutions,expectedRejections,offlineReplayed,offlineReview,invalidInverseBlocked};
 }
 console.log(JSON.stringify(product,null,2));
 process.exitCode=product.productionReady?0:1;
}else{
if(args.length===1&&args[0]==='--general')args.pop();
if (args.length===2 && args[0]==='--journal') {
  try {
    report.journal=summary(args[1]);
    if (report.journal.controllerHeld) report.blockers.push({id:'controller',action:'Inspect the active or interrupted lab controller before retrying.'});
    if(report.journal.quarantined&&report.journal.dispositions===0){
      report.blockers.push({id:'disposition',action:'Preserve the historical failures. Check the separate scoped sandbox disposition on the enrolled controller.'});
    }else if(report.journal.dispositions){
      report.blockers.push({id:'archive',action:'Verify the existing disposition against retained evidence and obtain a fresh maintenance window. No write authority follows from a stored record.'});
    }
    if (report.journal.pending) report.blockers.push({id:'pending',action:'Reconcile pending scopes through the approved recovery process.'});
  } catch {
    report.journal={status:'UNAVAILABLE'};
    report.errors.push({id:'invalid_journal'});
  }
} else if (args.length) report.errors.push({id:'usage',usage:'node scripts/release-readiness.mjs [--journal /absolute/path]'});
if (report.journal.status!=='OBSERVED') report.blockers.push({id:'inventory',action:'Check the current controller journal.'});
for(const blocker of report.blockers){
  blocker.basis=Object.hasOwn(requirements,blocker.id)?'qualification_required':
    blocker.id==='historical_drift'?'recorded_difference':blocker.id==='inventory'?'unavailable':'journal_observation';
}
process.exitCode=report.errors.length ? 2 : 1;
console.log(JSON.stringify(report,null,2));
}
