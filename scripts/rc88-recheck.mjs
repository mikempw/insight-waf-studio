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
const operations=new Map([['pair-rc88','result.json'],['settings-rc88','settings.json'],['access-rc88','access.json'],['reviews-rc88','reviews.json']]);
export function request88(scope){
 check(operations.has(scope));
 const name='bigip_lab_'+scope.replaceAll('-','_');
 return [['initialize',{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'studio-inspection',version:'88'}}],
  ['notifications/initialized',{}],['tools/list',{}],['tools/call',{name,arguments:{}}]]
  .map(([method,params],i)=>JSON.stringify({jsonrpc:'2.0',...(i===1?{}:{id:i}),method,params})).join('\n')+'\n';
}
export function response88(scope,output){
 check(operations.has(scope)&&typeof output==='string'&&output.length<=32768);
 const replies=output.trimEnd().split('\n').map(line=>JSON.parse(line));
 check(isDeepStrictEqual(replies.map(r=>r.id),[0,2,3])&&replies.every(r=>r.jsonrpc==='2.0'&&!r.error));
 const [setup,list,call]=replies.map(r=>r.result);
 check(setup.protocolVersion==='2025-11-25'&&list.tools.length===1&&
  list.tools[0].name==='bigip_lab_'+scope.replaceAll('-','_')&&
  isDeepStrictEqual(list.tools[0].inputSchema,{type:'object',properties:{},additionalProperties:false}));
 check(call.isError===false&&call.content.length===1&&call.content[0].type==='text');
 const result=JSON.parse(call.content[0].text);
 check(result.result==='OBSERVED'&&result.validationOnly===true&&result.status==='HOLD'&&result.unchanged===true&&
  result.reentryAuthorized===false&&result.deploymentEnabled===false&&result.rollbackVerified===false&&
  result.quarantines===2&&result.purpose===(scope==='reviews-rc88'?'ve-merge':scope==='access-rc88'?'access-discard':scope==='pair-rc88'?'prospective-validation':'readback-and-discard'));
 return result;
}
function run(){
 const [anchor,pins,first,second,hypervisor,output]=process.argv.slice(2);
 const access=process.argv[8]==='--access',reviews=process.argv[8]==='--ve-reviews';
 check(process.platform==='linux'&&process.getuid()!==0&&process.argv.length===(access||reviews?9:8)&&/^[a-f0-9]{64}$/.test(anchor));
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
 for(const [scope,file] of operations){
  if((scope==='access-rc88')!==access||(scope==='reviews-rc88')!==reviews)continue;
  console.error('Starting '+scope+' under the original journal guard.');
  const started=Date.now();
  const r=spawnSync(process.execPath,['test/ve-protocol.mjs','root',host,pins,scope+'@'+host,...sockets,anchor],
   {cwd,encoding:'utf8',input:request88(scope),timeout:1850000,maxBuffer:65536});
  check(!r.error&&r.status===0);
  const receipt=response88(scope,r.stdout);
  check(receipt.started>=started&&receipt.finished<=Date.now());
  writeFileSync(join(output,file),JSON.stringify(receipt),{mode:0o600,flag:'wx'});
 }
 const result=collect88(output,Date.now(),reviews?'reviews':access);
 console.log(JSON.stringify({recordedAt:result.recordedAt,batches:result.batches,negativeControls:result.negativeControls,
  status:result.status,validationOnly:true,deploymentEnabled:false}));
}
if(import.meta.main)try{run()}catch{
 console.error('Fresh checks incomplete. Inspect the attended session and retain both quarantines.');
 process.exitCode=1;
}
