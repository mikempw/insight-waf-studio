// Original controller only. Read-only VE operation. The backup key arrives
// through an anonymous pipe on fd 3 and never appears in the MCP request.
import {spawnSync} from 'node:child_process';
import {readFileSync,fstatSync} from 'node:fs';
import {userInfo} from 'node:os';
import {isIPv4} from 'node:net';
import {fileURLToPath} from 'node:url';
import {isDeepStrictEqual} from 'node:util';
import {sandboxProgress} from '../lib/rc88-sandbox-progress.mjs';
import {readBackupKey,verifyBundle,sha} from '../lib/rc88-saved-config.mjs';
import {original} from './rc88-admission.mjs';
const check=ok=>{if(!ok)throw Error('Incomplete sandbox assessment')};
const name='bigip_lab_preserve_rc88';
const parent=userInfo().homedir+'/.local/state/insight-studio';
function location(id){
 check(typeof id==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(id));
 return parent+'/saved-'+id;
}
function preserve([anchor,pins,...sockets]){
 const before=original();
 check(before.binding.inventory===anchor&&sockets.length===3&&fstatSync(3).isFIFO());
 const raw=readFileSync(parent+'/rc57-incidents/expectations.json');
 check(sha(raw)===anchor);
 const {targets,pins:expected}=JSON.parse(raw),host=targets[0].host;
 check(isIPv4(host)&&sha(readFileSync(pins))===expected);
 const input=[['initialize',{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'studio-preserve',version:'88'}}],
  ['notifications/initialized',{}],['tools/list',{}],['tools/call',{name,arguments:{}}]]
  .map(([method,params],i)=>JSON.stringify({jsonrpc:'2.0',...(i===1?{}:{id:i}),method,params})).join('\n')+'\n';
 const started=Date.now();
 const run=spawnSync(process.execPath,['test/ve-protocol.mjs','root',host,pins,'preserve-rc88@'+host,...sockets,anchor],
  {cwd:fileURLToPath(new URL('../',import.meta.url)),input,encoding:'utf8',stdio:['pipe','pipe','pipe',3],
   maxBuffer:32768,timeout:540000});
 check(!run.error&&run.status===0);
 const frames=run.stdout.trimEnd().split('\n').map(line=>JSON.parse(line));
 check(isDeepStrictEqual(frames.map(x=>x.id),[0,2,3])&&frames.every(x=>x.jsonrpc==='2.0'&&!x.error));
 const [init,list,call]=frames.map(x=>x.result);
 check(init.protocolVersion==='2025-11-25'&&list.tools.length===1&&list.tools[0].name===name&&
  isDeepStrictEqual(list.tools[0].inputSchema,{type:'object',properties:{},additionalProperties:false})&&
  call.isError===false&&call.content.length===1&&call.content[0].type==='text');
 const r=JSON.parse(call.content[0].text);
 check(r.result==='OBSERVED'&&r.purpose==='saved-pair'&&r.status==='HOLD'&&r.quarantines===2&&
  r.comparison.started>=started&&r.finished===r.comparison.finished&&r.finished<=Date.now()&&
  r.progress.next==='backups'&&r.savedFiles===4&&r.byteRestoreChecked===true&&
  r.completeApplianceBackup===false&&r.rollbackVerified===false&&r.reentryAuthorized===false&&
  r.deploymentEnabled===false&&isDeepStrictEqual(before,original()));
 check(sha(readFileSync(location(r.id)+'/manifest.json'))===r.pin);
 return r;
}
if(import.meta.main)try{
 check(process.platform==='linux'&&process.getuid()>0);
 const [action,...args]=process.argv.slice(2);
 let result;
 if(action==='check'&&!args.length)result=sandboxProgress();
 else if(action==='drill'&&!args.length){
  const {sandboxDrill}=await import('../lib/rc88-sandbox-drill.mjs');
  result=await sandboxDrill();
 }else if(action==='verify-copy'&&args.length===2){
  const key=readBackupKey();
  try{result={status:'HOLD',...verifyBundle(location(args[0]),key,args[1],args[0])}}
  finally{key.fill(0)}
 }else{
  check(action==='preserve'&&args.length===5);
  result=preserve(args);
 }
 console.log(JSON.stringify(result));
 process.exitCode=1; // A successful inspection is still a hold.
}catch{
 console.error('HOLD. Sandbox assessment incomplete. Keep both incident records and any protected copies.');
 process.exitCode=2;
}
