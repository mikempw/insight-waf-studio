// Attended workflow94 verification only. The caller owns both Studio locks,
// checks the sandbox closure and binds the grant to the trial implementation.
// No submitted files, fixture indexes, command strings or addresses from MCP.
import {spawnSync} from 'node:child_process';
import {readFileSync,lstatSync} from 'node:fs';
import {isDeepStrictEqual as same} from 'node:util';
import {isIPv4} from 'node:net';
import {sha} from '../lib/rc88-saved-config.mjs';
import {observe} from './rc94-isolated.mjs';

const check=ok=>{if(!ok)throw Error('Matrix observation unconfirmed')};
const hash=value=>sha(JSON.stringify(value));
const profiles=['asm,ltm','apm,ltm'];
// Pin the complete original observations, including ordered input hashes,
// versions, profiles, syntax outcomes and MCPD message IDs.
const pins=new Map(Object.entries({
 'matrix-waf':[99,'6e0c629d7e768d5f26dc8e55d325d13f38b6159867d88e4e4d8857ef45c0776a'],
 'matrix-guards':[81,'7a93ceda8c32c9b82fa4bd57f0157cc7fc55c9fcfbd178c890bfd5f0aabb4889'],
 'matrix-dnswaf':[96,'d5a75c96afc60ad4d585443bb7439b7d73b3decb39ed1cd84d47944bc5732686'],
 'matrix-firewall':[117,'6f3f9ade5a7302a45279bd326fab75117f3ece8219d53dfd438d87f22d4d4713'],
 'matrix-fwattached':[250,'88e2941288da6db75c136b3cfe64ba985d9e507dd1a8e3a9d3cb051bec95943f'],
 'matrix-fwother':[249,'88e2941288da6db75c136b3cfe64ba985d9e507dd1a8e3a9d3cb051bec95943f'],
 'matrix-access':[63,'06c4b198387e4cadb62ef079ca6e4bc2397138bf9f2ac94c04d425434d7e010f'],
 'matrix-sites':[66,'85a3e0457437abbe65a5960c3421b44d2fcc0ae03fd3a9de47ee7d5aff4fbc95'],
 'matrix-queries':[36,'d6580026870dd64b374054080f26c3a0a1344ffd75db46e88e71dc810f4bd45f'],
 'matrix-failover':[66,'9a3f3ffa31f67c4c1439c2ab800277c3e79f1d6135811679fdf32ce722438d4f']
}));
export function matrixScope(step){
 return pins.has(step)?hash(['workflow94/verify-merge',step,profiles,...pins.get(step)]):null;
}
const read=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');
async function prepare(step){
 const [size,pin]=pins.get(step),part=step.slice(7);
 const firewall=part==='fwattached'||part==='fwother';
 const raw=read(firewall?'rc91-ve-firewall-repeat.json':'rc91-ve-matrix-'+part+'.json');
 check(sha(raw)===pin);
 const data=JSON.parse(raw);
 const prior=firewall?data[part]:data;
 check(prior.part===part&&prior.version==='17.5.1.6'&&prior.build==='0.0.25'&&prior.result==='OBSERVED'&&
  prior.validationOnly===true&&prior.unchanged===true&&prior.deploymentEnabled===false&&
  same(prior.profiles.map(p=>p.modules),profiles)&&prior.reports.length===2&&prior.reports.every(rows=>rows.length===size));
 const {prepareFull,selectCases,recheckHeld}=await import('./ve-corpus.mjs');
 await prepareFull();
 const keys=['asm','apm'].map(name=>'rc88-full-'+name+'-'+part);
 const cases=selectCases(keys[0]);
 check(cases.length===size&&same(cases,selectCases(keys[1]))&&
  cases.every(({text,sha256})=>Buffer.byteLength(text)<=8192&&!/['\r\0]|@EPHEMERAL@/.test(text)&&sha(text)===sha256)&&
  hash(cases.map(c=>c.sha256))===prior.inputs);
 return {prior,keys,cases,recheckHeld};
}

function checkLink({target,guest},i,ref){
 check(target.name==='F5BIGIP'+(i+1)&&ref.name===target.name&&isIPv4(target.host)&&sha(target.host)===ref.target&&
  ref.modules===profiles[i]&&/^[0-9a-f:]{17}$/.test(target.mac)&&Array.isArray(guest));
 const socket=guest[4];
 check(/^\/[a-zA-Z0-9_.\/-]+$/.test(socket)&&same(guest,['-T','-F','/dev/null','-S',socket,
  '-oBatchMode=yes','-oProxyCommand=false','--','root@'+target.host]));
 const stat=lstatSync(socket);
 check(stat.isSocket()&&stat.uid===process.getuid()&&(stat.mode&0o077)===0);
}
function inspect(link,i,ref){
 checkLink(link,i,ref);
 // observe checks readiness, the management MAC, saved files, boot identity,
 // provisioning and the absence of configured test services.
 const state=observe(link,i);
 check(['running','saved','boot','modules'].every(key=>state[key]===ref[key]));
 const input=read('../offline/src/probe.sh')+'\n'+
  'set -eo pipefail\n'+
  'tmsh -q show sys failover </dev/null | grep -q "^Failover active"\n'+
  'runtime=$(tmsh -q -c "cd /; show ltm virtual recursive; show ltm pool recursive; show ltm node recursive" </dev/null)\n'+
  '[[ -z "$runtime" ]]\n'+
  'tmsh -q -c "cd /; list recursive" </dev/null | awk \'/qa_|qa_tenant|ASM_qa_|rc45_/{n++}END{exit n!=0}\'\n'+
  'snapshot </dev/null\n';
 const r=spawnSync('/usr/bin/ssh',[...link.guest,'bash -s'],{input,encoding:'utf8',
  stdio:['pipe','pipe','ignore'],timeout:40000,maxBuffer:1024});
 check(!r.error&&r.status===0&&/^17\.5\.1\.6 0\.0\.25 nominal Standalone(?: [0-9a-f]{64}){3}\n$/.test(r.stdout));
 const snapshot=r.stdout.trimEnd();
 check(snapshot.split(' ')[4]===ref.running);
 return {state,binding:{host:link.target.host,modules:state.modules,snapshot}};
}

function summarize(part,reports){
 const mismatches=[];
 const summaries=reports.map((rows,i)=>{
  const counts={};
  check(rows.length===part.cases.length);
  for(const [index,row] of rows.entries()){
   const [exit,status,...codes]=row;
   check(exit===0&&status==='ACCEPTED'&&!codes.length||
    exit===1&&(['SYNTAX_REJECTED','INPUT_REJECTED'].includes(status)&&!codes.length||
     status==='MCPD_REJECTED'&&codes.length===1&&/^[a-f0-9]{8}$/.test(codes[0])));
   counts[status]=(counts[status]||0)+1;
   const expected=part.prior.reports[i][index];
   if(!same(row,expected))mismatches.push({slot:i+1,index,expected,actual:row});
  }
  return {modules:profiles[i],counts,observations:rows.length,digest:hash(rows)};
 });
 return {summaries,mismatches};
}

export async function matrixTrial(step,links,grant,confirm){
 const scope=matrixScope(step);
 check(scope&&grant.scope==='workflow94'&&grant.wizardFixture===scope&&grant.deploymentEnabled===false&&
  grant.disposableCopies===false&&grant.references.length===2&&links.length===2&&
  grant.references[0].target!==grant.references[1].target&&typeof confirm==='function');
 const current=async()=>check((await confirm())!==false&&Date.now()<grant.expires&&grant.wizardFixture===scope);
 await current();
 const part=await prepare(step);
 await current();
 const started=Date.now();
 const inspectPair=()=>links.map((link,i)=>inspect(link,i,grant.references[i]));
 const before=inspectPair(),reports=[[],[]];
 // recheckHeld pins each declaration to a fixed position in the complete
 // corpus, checks the raw snapshot after every merge and has a 15 min timeout.
 // Always finish both SSH streams before rechecking or releasing the pair.
 for(let offset=0;offset<part.cases.length;offset+=125){
  const positions=Array.from({length:Math.min(125,part.cases.length-offset)},(_,j)=>offset+j);
  await current();
  const replies=await Promise.allSettled(links.map(async(link,i)=>{
   checkLink(link,i,grant.references[i]);
   const result=await part.recheckHeld(link.guest,part.keys[i],before[i].binding,positions);
   check(result.result==='OBSERVED'&&result.mode==='verify-merge'&&result.unchanged===true&&
    result.provisioned.join(',')===profiles[i]&&result.rows.length===positions.length);
   return result.rows.map((row,j)=>{
    check(row.sha256===part.cases[positions[j]].sha256&&row.status!=='INCONCLUSIVE');
    return [row.exit,row.status,...row.codes];
   });
  }));
  check(same(before,inspectPair()));
  await current();
  for(const [i,reply] of replies.entries()){
   check(reply.status==='fulfilled');
   reports[i].push(...reply.value);
  }
 }
 const {summaries,mismatches}=summarize(part,reports);
 const finished=Date.now();
 check(started<finished&&finished<grant.expires);
 return {result:'OBSERVED',status:mismatches.length?'MISMATCH':'MATCH',version:part.prior.version,build:part.prior.build,
  mode:'verify-merge',part:part.prior.part,inputs:part.prior.inputs,started,finished,profiles:profiles.slice(),
  validationOnly:true,unchanged:true,rollbackVerified:false,deploymentEnabled:false,
  summaries,mismatches,evidence:hash([scope,grant.code,before,started,finished,reports])};
}
