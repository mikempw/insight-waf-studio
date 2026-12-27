// Executable paths belong to the controller installation, never a request.
import {fileURLToPath} from 'node:url';
import {spawn} from 'node:child_process';
import {createHash} from 'node:crypto';

export const windows=process.platform==='win32';
export const nativePath=fileURLToPath(new URL(windows?
 '../offline/bin/windows-x86_64/studio-review.exe':'../offline/bin/linux-x86_64/bigip-offline',import.meta.url));
export const sshPath=windows?process.env.SystemRoot+'\\System32\\OpenSSH\\ssh.exe':'/usr/bin/ssh';

export function sshArguments(cfg,pin){
 const file=pin.replaceAll('\\','/');
 if(!/^[a-zA-Z0-9_ .:/-]+$/.test(file))throw Error('ENROLLMENT');
 return ['-T','-F','none','-oBatchMode=yes','-oStrictHostKeyChecking=yes',
  '-oUserKnownHostsFile="'+file+'"','-oGlobalKnownHostsFile=none','-oUpdateHostKeys=no',
  '-oForwardAgent=no','-oClearAllForwardings=yes','-oConnectTimeout=10','--',cfg.user+'@'+cfg.management];
}

// Frame the compiled, bounded guest on stdin. Windows has a 32 KiB command
// line limit. Keep the rest of stdin available for the guarded protocol.
export function openGuest(guest,program){
 const digest=createHash('sha256').update(program).digest('hex');
 const loader="/bin/bash -c 'IFS= read -r frame && script=$(printf %s \"$frame\" | base64 -d) && "+
  "[[ $(printf %s \"$script\" | sha256sum) = "+digest+"* ]] && exec /bin/bash -c \"$script\"'";
 const child=spawn(sshPath,[...guest,loader],{stdio:['pipe','pipe','ignore'],timeout:360000,windowsHide:true});
 child.stdin.on('error',()=>{});
 child.stdin.write(Buffer.from(program).toString('base64')+'\n');
 return child;
}
