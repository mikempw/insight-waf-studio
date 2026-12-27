// Verify the operator build and both fixed exercise results. A matching
// installation never substitutes for review of the customer's proposal.
import {readFileSync,accessSync,constants} from 'node:fs';
import {createHash} from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';
const hash=v=>createHash('sha256').update(v).digest('hex');
const path=file=>new URL('../'+file,import.meta.url);
const text=file=>readFileSync(path(file),'utf8').replaceAll('\r\n','\n');
const inputs=['lib/plan-guest.sh','lib/plan-journal.mjs','lib/plan-mcp.mjs','lib/verified-plan.mjs',
 'lib/live-priority.mjs','lib/live-guard.sh','lib/live-verify.mjs','public/rollback-evidence.mjs',
 'public/change-wizard.mjs','public/offline-worker.js','offline/src/probe.sh','offline/src/interactive.sh',
 'offline/src/transport-probe.sh'];
export const planBuild=()=>hash(JSON.stringify(inputs.map(file=>[file,hash(text(file))])));
const observation='8996ff7a59cb4da158370bcd4ea8c98ffdd56ebfa603a0673231c5afdbbd8333';
const binary='offline/bin/linux-x86_64/bigip-offline';
export function pairedTransactions(rows,service=false){
 const phases=service?['REVIEWED','REVIEWED','RETAINED','RETAINED','RESTORED']:['REVIEWED','RETAINED','RETAINED','RESTORED','REVIEWED','RECOVERED_FAILURE',
  'REVIEWED','RETAINED','RETAINED','RESTORED'];
 const samples=Array.from(service?'AAAAA':'AAAAAAAAAABA',letter=>letter.repeat(16));
 return Array.isArray(rows)&&rows.length===2&&rows.every((r,i)=>
  r?.result==='OBSERVED'&&r.status==='OBSERVED'&&r.version==='17.5.1.6'&&r.build==='0.0.25'&&
  r.modules===['asm,ltm','apm,ltm'][i]&&r.cleanup===true&&r.productionApproved===false&&r.replayRejected===true&&
  isDeepStrictEqual(r.phases,phases)&&isDeepStrictEqual(r.samples,samples)&&
  Array.isArray(r.proposals)&&r.proposals.length===2&&new Set(r.proposals).size===2&&
  r.proposals.every(x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x))&&isDeepStrictEqual(r.proposals,rows[0].proposals));
}
export function planQualification(){
 try{
  if(process.platform!=='linux'||process.arch!=='x64')return false;
  accessSync(path(binary),constants.X_OK);
  const bytes=text('evidence/live-plans.json'),record=JSON.parse(bytes);
  return hash(bytes)===observation&&record.implementation===planBuild()&&pairedTransactions(record.service,true)&&
   record.firstImplementation==='fa4cfc424da547ac05fc047bac075814b7b55e4c39e9f09677f5e177bfbe2ca6'&&pairedTransactions(record.results)&&
   hash(readFileSync(path(binary)))==='2cf2cd85772bd705adcbbe7843516baab97ca6d2dcccf3d0ade7beccf8448489';
 }catch{return false}
}
