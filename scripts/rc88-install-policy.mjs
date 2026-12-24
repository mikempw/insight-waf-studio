// First installation only. Run from a verified root-controlled release.
// An independent public pin and comparison against the original controller
// are required. This tool cannot start a listener or sign a lease.
import {constants as C,lstatSync,openSync,closeSync,fchmodSync,fsyncSync,
 linkSync,unlinkSync,readFileSync,realpathSync,writeFileSync} from 'node:fs';
import {randomUUID} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {isDeepStrictEqual} from 'node:util';
import {checkPolicyFile} from '../lib/disposition-broker.mjs';

const dir='/etc/insight-studio',target=dir+'/disposition.json';
const check=ok=>{if(!ok)throw Error('Policy installation unconfirmed')};
function absent(path){
 try{lstatSync(path)}catch(e){if(e.code==='ENOENT')return;throw e}
 throw Error('Existing controller material');
}
function protectedDirectory(){
 for(const path of ['/etc',dir]){
  const entry=lstatSync(path);
  check(entry.isDirectory()&&entry.uid===0&&!(entry.mode&0o022)&&realpathSync(path)===path);
 }
 absent('/run/insight-studio/disposition.sock');
}
// For the isolated installation test and the checked CLI below. No custom
// filesystem destination is accepted.
export function publishFirstPolicy(bytes,pin){
 check(process.platform==='linux'&&process.getuid()===0&&process.geteuid()===0);
 check(checkPolicyFile(bytes).sha256===pin);
 protectedDirectory();
 absent(target);
 const temp=dir+'/.public-'+randomUUID();
 const directory=openSync(dir,C.O_RDONLY|C.O_DIRECTORY|C.O_NOFOLLOW);
 try{
  const fd=openSync(temp,C.O_WRONLY|C.O_NOFOLLOW|C.O_CREAT|C.O_EXCL,0o600);
  try{
   writeFileSync(fd,bytes);
   fchmodSync(fd,0o444);
   fsyncSync(fd);
   protectedDirectory();
   linkSync(temp,target); // Atomic no-replace, even for dangling symlinks.
  }finally{
   closeSync(fd);
   unlinkSync(temp);
  }
  fsyncSync(directory);
  const st=lstatSync(target);
  check(st.isFile()&&st.nlink===1&&st.uid===0&&(st.mode&0o7777)===0o444&&readFileSync(target).equals(bytes));
 }finally{closeSync(directory)}
}

function ownerCheck(mode,uid,gid,pin,input){
 const script=fileURLToPath(new URL('./rc88-policy-check.mjs',import.meta.url));
 const child=spawnSync('/usr/bin/setpriv',['--reuid',uid,'--regid',gid,'--clear-groups',
  '--no-new-privs','--bounding-set=-all',process.execPath,script,'--'+mode,pin],
  {env:{PATH:'/usr/bin:/bin'},input,timeout:15000,maxBuffer:4096,encoding:'utf8'});
 check(!child.error&&child.status===1&&isDeepStrictEqual(JSON.parse(child.stdout),{
  status:'HOLD',reason:mode.toUpperCase()+'_PIN_AND_BINDINGS_MATCH',authorityVerified:false,
  historicalRecoveryVerified:false,reentryAuthorized:false,deploymentEnabled:false}));
}

if(import.meta.main)try{
 const [uid,gid,pin]=process.argv.slice(2);
 check(process.platform==='linux'&&process.getuid()===0&&process.versions.node.split('.')[0]==='24'&&
  process.argv.length===5&&[uid,gid].every(x=>/^[1-9][0-9]{0,9}$/.test(x)&&Number(x)<4294967295)&&
  /^[0-9a-f]{64}$/.test(pin));
 let n=0;const chunks=[];
 for await(const part of process.stdin){n+=part.length;check(n<=4096);chunks.push(part)}
 const policy=Buffer.concat(chunks);
 check(checkPolicyFile(policy).sha256===pin);
 protectedDirectory();
 absent(target);
 ownerCheck('staged',uid,gid,pin,policy);
 publishFirstPolicy(policy,pin);
 ownerCheck('installed',uid,gid,pin,Buffer.alloc(0));
 console.log('HOLD. Public policy installed and matched. Authority, exclusion and recovery remain unverified.');
 process.exitCode=1;
}catch{
 console.error('HOLD. Installation unconfirmed. Inspect the fixed destination before retrying. Leave the relay stopped.');
 process.exitCode=2;
}
