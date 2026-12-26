import {coverageParts} from './rc91-triple-coverage.mjs';
// One controller guard, one serial stream per VE. Wait for both streams to
// settle before post-check, including when either SSH transport fails.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {fstatSync,writeSync,readFileSync} from 'node:fs';
import {pairObserver} from './rc88-trial.mjs';
import {prepareFull,selectCases,recheck} from './ve-corpus.mjs';
import {forecasts,workerBytes} from './rc88-cross-trial.mjs';

const hash=x=>createHash('sha256').update(x).digest('hex');
const engine=()=>hash(readFileSync('offline/bin/rc88/bigip-offline'));
const key=(n,i)=>'rc88-full-'+(i?'apm':'asm')+'-'+n;
export async function fullForecast(part){
 assert.ok(coverageParts.includes(part)||part==='triples'||part==='state'||part==='remedies'||part==='transport'||part==='constraints'||part==='filter'||part==='persistence'||part==='derived'||part==='snat'||part==='translations'||part==='novel'||part==='holdout'||part==='repairs'||part==='sites'||part==='queries'||part==='access'||part==='accessfix'||part==='accessprobe'||part==='affinity'||part==='dual'||part==='edge'||part==='private'||part==='bindings'||part==='sni'||part==='tlsstack'||part==='tlsfix'||part==='hostnames'||part==='tlsparent'||part==='tlssequence'||part==='h2'||part==='h2mode'||part==='h2router'||part==='h2extra'||part==='dnswafcustom'||part==='iroutes'||part==='iroutecustom'||part==='gateways'||part==='gatewaycustom'||part==='vsix'||part==='vsixcustom'||part==='adminflags'||part==='statuswords'||part==='httpproxy'||part==='httpmore'||part==='httpchains'||part==='httpoptions'||part==='cookiemore'||part==='cookielimits'||part==='cookieprofile'||part==='sourcemore'||part==='sourcemask'||part==='failmore'||part==='failover'||part==='methodmore'||part==='methodguard'||part==='methods'||part==='firefix'||part==='fireports'||part==='dnswaf'||part==='fastpath'||part==='fpcontrol'||part==='ceilings'||part==='limits'||part==='cadence'||part==='probes'||part==='health'||part==='aclmerge'||part==='fwattached'||part==='fwother'||part==='firewall'||part==='guards'||part==='waf'||part==='routes'||part==='weights'||part==='tiers'||part==='selection'||part==='explicit'||part==='listeners'||part==='contexts'||part==='links'||part==='stacks'||part==='pairs'||part==='controls'||part==='variants'||part==='followup'||(Number.isInteger(part)&&part>=0&&part<=6));
 await prepareFull();
 const rows=selectCases(key(part,0));
 assert.deepEqual(rows,selectCases(key(part,1)));
 return {part,inputs:hash(JSON.stringify(rows.map(r=>r.sha256))),...await forecasts(rows)};
}
export async function fullTrial(host,pins,sockets,anchor,args,part){
 let phase='OFFLINE';
 try{
 const before=engine(),offline=await fullForecast(part);
 phase='BASELINE';
 const {samples,observe,bind}=pairObserver(host,pins,sockets,anchor,args,true);
 observe();
 const settled=await Promise.allSettled([0,1].map(async i=>{
  const [transport,binding]=bind(i);
  const result=await recheck(transport,key(part,i),binding);
  assert.equal(result.provisioned.join(','),binding.modules);
  assert.equal(result.unchanged,true);
  return result.rows.map(r=>[r.exit,r.status,...r.codes]);
 }));
 const labels=settled.map(s=>s.status==='fulfilled'?'DONE':
  /^(SSH_(?:[0-9]{1,3}|OTHER)_[0-9]{1,3}|PARSE_[0-9]{1,3}_(?:ORDER|[0-9]{1,3}))$/.test(s.reason?.message)?s.reason.message:'ERROR').join('_');
 phase='POST_'+labels;
 observe();
 phase='STREAM_'+labels;
 assert.equal(engine(),before);
 assert.equal(hash(workerBytes()),offline.worker);
 assert.ok(settled.every(s=>s.status==='fulfilled'));
 const reports=settled.map(r=>r.value);
 return {result:'OBSERVED',status:'HOLD',purpose:'ve-full',version:samples[0].version,build:samples[0].build,
  started:samples[0].started,finished:samples.at(-1).finished,engine:before,...offline,
  evidence:hash(JSON.stringify(['rc88/full',before,offline,samples,reports])),
  profiles:samples[0].profiles.map(({modules,reason})=>({modules,reason})),reports,
  unchanged:true,validationOnly:true,quarantines:2,exclusiveWriterProven:false,serviceRecoveryVerified:false,
  rollbackVerified:false,historicalRecoveryVerified:false,reentryAuthorized:false,deploymentEnabled:false};
 }catch{
  try{
   if(process.env.STUDIO_PREDICTION_DIAGNOSTIC==='3'&&fstatSync(3).isSocket())writeSync(3,'FULL_'+phase);
  }catch{}
  throw Error('Catalog observation unconfirmed');
 }
}
