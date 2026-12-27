// Owner-only storage for the controller identity, target pin and rollback journal.
import {userInfo} from 'node:os';
import {lstatSync,realpathSync,mkdirSync,writeFileSync,readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {isIPv4} from 'node:net';
import {join,isAbsolute,normalize} from 'node:path';
import {windows} from './plan-runtime.mjs';

const check=ok=>{if(!ok)throw Error('ENROLLMENT')};
const files=['target.json','known_hosts','plan-service.json','live.sqlite'];
const identity=userInfo();
export const enrollmentDir=join(identity.homedir,'.insight-studio-live');
export const controllerDir=join(identity.homedir,'.insight-studio-controller');
function windowsAccess(dir,names,create){
 // System PowerShell only. All arguments are supplied as data on stdin.
 const program=String.raw`
 $ErrorActionPreference='Stop'
 $request=[Console]::ReadLine()|ConvertFrom-Json
 $dir=$request.dir
 $me=[Security.Principal.WindowsIdentity]::GetCurrent().User
 if ($request.create){
  $acl=New-Object Security.AccessControl.DirectorySecurity
  $acl.SetAccessRuleProtection($true,$false)
  $acl.SetOwner($me)
  $rule=New-Object Security.AccessControl.FileSystemAccessRule($me,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
  $acl.AddAccessRule($rule)
  [void][IO.Directory]::CreateDirectory($dir,$acl)
 }
 $paths=@($dir)
 foreach ($name in $request.names){$paths+=[IO.Path]::Combine($dir,$name)}
 foreach ($path in $paths){
  $info=Get-Item -LiteralPath $path -Force
  if ($info.Attributes -band [IO.FileAttributes]::ReparsePoint){exit 2}
  $acl=$info.GetAccessControl()
  if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $me.Value){exit 3}
  foreach($entry in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
   if ($entry.AccessControlType -eq 'Allow' -and $entry.IdentityReference.Value -notin @($me.Value,'S-1-5-18','S-1-5-32-544')){exit 4}
  }
 }
 [Console]::Write('PRIVATE')
`;
 const r=spawnSync(join(process.env.SystemRoot,'System32','WindowsPowerShell','v1.0','powershell.exe'),
  ['-NoLogo','-NoProfile','-NonInteractive','-Command',program],
  {input:JSON.stringify({dir,names,create})+'\n',encoding:'utf8',windowsHide:true,timeout:12000});
 check(!r.error&&r.status===0&&r.stdout==='PRIVATE');
}
export function present(path){
 try{lstatSync(path);return true}catch(e){if(e.code==='ENOENT')return false;throw e}
}
export function privatePaths(dir,names=[],create=false){
 check(isAbsolute(dir)&&normalize(dir)===dir&&names.every(n=>/^[\w.-]+$/.test(n)&&n!=='.'&&n!=='..'));
 if(windows){
  check(/^[A-Za-z]:\\[a-zA-Z0-9_ .\\-]+$/.test(dir));
  windowsAccess(dir,names,create);
 }else{
  check(identity.uid>0);
  if(create)mkdirSync(dir,{mode:0o700});
 }
 const ids=[];
 for(const name of ['',...names]){
  const path=name?join(dir,name):dir;
  const s=lstatSync(path,{bigint:true});
  check(realpathSync.native(path)===path&&!s.isSymbolicLink()&&
   (name?s.isFile()&&s.nlink===1n:s.isDirectory()));
  if(!windows)check(Number(s.uid)===identity.uid&&(s.mode&0o7777n)===(name?0o600n:0o700n));
  ids.push(s.dev+'/'+s.ino);
 }
 return ids.join(':');
}
export function writePrivate(path,value){
 writeFileSync(path,value,{flag:'wx',mode:0o600,flush:true});
}
export function parseEnrollment(data){
 check(data&&Object.keys(data).sort().join(',')==='after,before,hostKey,management,service,user');
 const {management,service,user,hostKey,before,after}=data;
 check(isIPv4(management)&&isIPv4(service)&&management!==service&&
  typeof user==='string'&&/^[a-zA-Z_][a-zA-Z0-9_.-]{0,31}$/.test(user));
 check([before,after].every(x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x)));
 check(typeof hostKey==='string'&&hostKey.length<=4096);
 const parts=hostKey.split(' ');
 check(parts.length===2&&['ssh-ed25519','ssh-rsa','ecdsa-sha2-nistp256','ecdsa-sha2-nistp384','ecdsa-sha2-nistp521'].includes(parts[0]));
 const bytes=Buffer.from(parts[1],'base64');
 check(bytes.toString('base64')===parts[1]);
 let offset=0;
 function field(){
  check(offset+4<=bytes.length);
  const size=bytes.readUInt32BE(offset);
  offset+=4;
  check(size>0&&offset+size<=bytes.length);
  const value=bytes.subarray(offset,offset+size);
  offset+=size;
  return value;
 }
 check(field().equals(Buffer.from(parts[0])));
 if(parts[0]==='ssh-ed25519')check(field().length===32);
 else if(parts[0]==='ssh-rsa')check(field().length<=8&&field().length>=128);
 else{
  const curve=parts[0].slice(11);
  check(field().equals(Buffer.from(curve)));
  const point=field();
  check(point[0]===4&&point.length===({nistp256:65,nistp384:97,nistp521:133})[curve]);
 }
 check(offset===bytes.length);
 return [JSON.stringify({management,service,user}),management+' '+hostKey+'\n',JSON.stringify({before,after}),''];
}
export function initializeEnrollment(data,dir=enrollmentDir){
 const contents=parseEnrollment(data);
 // Never recreate a missing journal in an existing enrollment.
 check(!present(dir));
 privatePaths(dir,[],true);
 for(const [i,file] of files.entries())writePrivate(join(dir,file),contents[i]);
 privatePaths(dir,files);
}
export function readEnrollment(dir=enrollmentDir){
 const identity=privatePaths(dir,files);
 const read=name=>readFileSync(join(dir,name),'utf8');
 return {identity,config:read('target.json'),hosts:read('known_hosts').trim(),policy:read('plan-service.json')};
}
