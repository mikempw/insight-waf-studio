// Controller-owned attended MCP client. No command parameters from a browser.
import {spawnSync} from 'node:child_process';
import {userInfo} from 'node:os';
import {readFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {isDeepStrictEqual} from 'node:util';
import {isIPv4} from 'node:net';
import {original} from './rc88-admission.mjs';
import {sha,protectedFile,verifyDirectory,readBackupKey} from '../lib/rc88-saved-config.mjs';
import {inspectDisk} from '../lib/rc88-vm-stream.mjs';
import {assertArchiveSamples} from '../lib/rc88-prospective.mjs';

const parent=userInfo().homedir+'/.local/state/insight-studio';
const check=ok=>{if(!ok)throw Error('VM archive unconfirmed')};
const tool='bigip_lab_archive_rc88';
export function archiveRequest(){
 return [['initialize',{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'studio-host-backup',version:'88'}}],
  ['notifications/initialized',{}],['tools/list',{}],['tools/call',{name:tool,arguments:{}}]]
  .map(([method,params],i)=>JSON.stringify({jsonrpc:'2.0',...(i===1?{}:{id:i}),method,params})).join('\n')+'\n';
}
// The file reader separately authenticates the controller and disk streams.
export function validateArchiveManifest(bytes,id,pin,capture){
 check(Buffer.isBuffer(bytes)&&bytes.length<=65536&&sha(bytes)===pin);
 const {schema,id:stored,inventory,history,state,files,samples}=JSON.parse(bytes);
 check(bytes.equals(Buffer.from(JSON.stringify({schema,id:stored,inventory,history,state,files,samples}))));
 check(schema===1&&stored===id&&Array.isArray(files)&&files.length===2);
 assertArchiveSamples(samples,state);
 if(capture)check(capture.started===samples[0].started&&capture.finished===samples[1].finished);
 return {files,base:{schema,id,inventory,history,state}};
}
function readManifest(id,pin,capture){
 check(/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(id));
 const dir=parent+'/archive-'+id;
 verifyDirectory(dir);
 const bytes=protectedFile(dir+'/manifest.json',65536);
 const {base,files}=validateArchiveManifest(bytes,id,pin,capture);
 const {binding}=original();
 check(base.inventory===binding.inventory&&base.history===binding.journalDigest);
 return {dir,files,base};
}
export async function verifyDiskPair(id,pin,key){
  check(Buffer.isBuffer(key)&&key.length===32);
  const {dir,files,base}=readManifest(id,pin);
  const manifest=readFileSync(parent+'/rc57-incidents/expectations.json');
  check(sha(manifest)===base.inventory);
  const {targets}=JSON.parse(manifest),disks=[];
  for(const slot of [0,1]){
   const {result,disk}=await inspectDisk(dir+'/'+slot+'.vma.zst.enc',key,{...base,slot},targets[slot]);
   check(isDeepStrictEqual(files[slot],result));
   disks.push(disk);
  }
  check(isDeepStrictEqual(readManifest(id,pin),{dir,files,base}));
  return {status:'HOLD',verifiedStreams:2,disks,guestRestoreTested:false,rollbackVerified:false,
   reentryAuthorized:false,deploymentEnabled:false};
}
async function verify([id,pin]){
 const key=readBackupKey();
 try{return await verifyDiskPair(id,pin,key)}
 finally{key.fill(0)}
}
function backup([anchor,pins,...sockets]){
 const before=original();
 const raw=readFileSync(parent+'/rc57-incidents/expectations.json');
 check(before.binding.inventory===anchor&&sha(raw)===anchor&&sockets.length===3);
 const manifest=JSON.parse(raw),host=manifest.targets[0].host;
 check(isIPv4(host)&&sha(readFileSync(pins))===manifest.pins);
 const started=Date.now();
 const r=spawnSync(process.execPath,['test/ve-protocol.mjs','root',host,pins,'archive-rc88@'+host,...sockets,anchor],
  {cwd:fileURLToPath(new URL('../',import.meta.url)),input:archiveRequest(),encoding:'utf8',
   stdio:['pipe','pipe','inherit',3,4],maxBuffer:32768,timeout:7400000});
 check(!r.error&&r.status===0);
 const frames=r.stdout.trimEnd().split('\n').map(line=>JSON.parse(line));
 check(isDeepStrictEqual(frames.map(x=>x.id),[0,2,3])&&frames.every(x=>x.jsonrpc==='2.0'&&!x.error));
 const [init,list,call]=frames.map(x=>x.result);
 check(init.protocolVersion==='2025-11-25'&&list.tools.length===1&&list.tools[0].name===tool&&
  isDeepStrictEqual(list.tools[0].inputSchema,{type:'object',properties:{},additionalProperties:false})&&
  call.isError===false&&call.content.length===1&&call.content[0].type==='text');
 const out=JSON.parse(call.content[0].text);
 check(out.result==='OBSERVED'&&out.purpose==='attached-vm-archives'&&out.status==='HOLD'&&
  out.started>=started&&out.finished<=Date.now()&&out.finished>out.started&&out.archives===2&&
  out.nativeArchiveCheck===true&&out.encryptedReadback===true&&out.quarantines===2&&
  out.guestRestoreTested===false&&out.rollbackVerified===false&&out.reentryAuthorized===false&&
  out.deploymentEnabled===false&&isDeepStrictEqual(before,original()));
 readManifest(out.id,out.pin,out);
 return out;
}
if(import.meta.main)try{
 const [action,...args]=process.argv.slice(2);
 check(process.platform==='linux'&&process.getuid()>0);
 check(action==='capture'&&args.length===5||action==='verify'&&args.length===2);
 console.log(JSON.stringify(action==='capture'?backup(args):await verify(args)));
 process.exitCode=1;
}catch{
 console.error('HOLD. Archive unconfirmed. Inspect the host job and retain partial files. Do not restore.');
 process.exitCode=2;
}
