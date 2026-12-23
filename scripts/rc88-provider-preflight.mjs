// Release-side check only. Compare the three role archives to the reviewed
// Git objects, without extracting, installing or running any packaged code.
// Supply a separately retained digest of SHA256SUMS, never a pin generated
// from the package being checked. No policy or credential file is read.
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {constants as C,closeSync,fstatSync,lstatSync,openSync,readFileSync,readdirSync,realpathSync} from 'node:fs';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {gunzipSync} from 'node:zlib';

const root=fileURLToPath(new URL('..',import.meta.url));
const sha=data=>createHash('sha256').update(data).digest('hex');
const check=value=>{if(!value)throw Error('Provider release unconfirmed')};
const common=['authority-approvals','authority-service','disposition-broker','execution-journal','incident-audit',
 'incident-retirement','incident-review','journal-extensions','journal-integrity','rc47-readiness','recovery-proof','requalification'];
const modules=(...names)=>[...common,...names].map(name=>'lib/'+name+'.mjs');
const roles={
 'insight-authority-proxy':['scripts/authority-proxy.mjs','deploy/insight-authority-proxy.service','RC75-PROXY.md'],
 'insight-authority':['scripts/authority-service.mjs','deploy/insight-authority.service',...modules('authority-archive'),
  'RC75.md','RC75-APPROVALS.md'],
 'insight-provider':['scripts/approval-provider.mjs','scripts/approval-peer.py','deploy/insight-provider.service',
  'deploy/insight-provider-enroll.service','deploy/insight-approval-peer.service','deploy/insight-approval-peer.socket',
  ...modules('approval-provider','provider-evidence','provider-fence'),'RC76.md','RC76-PEER.md','RC75-APPROVALS.md']
};
const names=['REVISION',...Object.keys(roles).map(role=>role+'.tar.gz')];
const denied={installed:false,authorityVerified:false,reentryAuthorized:false,deploymentEnabled:false};
function read(directory,name){
 const fd=openSync(join(directory,name),C.O_RDONLY|C.O_NOFOLLOW|C.O_NONBLOCK);
 try{
  const st=fstatSync(fd);
  check(st.isFile()&&st.nlink===1&&st.size>0&&st.size<=1048576);
  const data=readFileSync(fd);
  check(data.length===st.size);
  return data;
 }finally{closeSync(fd)}
}
function git(...args){
 const r=spawnSync('git',['--no-replace-objects',...args],{cwd:root,maxBuffer:4194304,timeout:15000});
 check(r.status===0&&!r.error);
 return r.stdout;
}
function runtime(path){
 try{
  const st=lstatSync(realpathSync(path));
  if(!st.isFile()||st.uid!==0||!(st.mode&0o111)||(st.mode&0o022))return 'CHECK_INSTALLATION';
  return 'PRESENT_UNVERIFIED';
 }catch(error){return error.code==='ENOENT'?'ABSENT':'CHECK_INSTALLATION'}
}

export function verifyProviderRelease(directory,manifestPin){
 check(process.platform==='linux'&&typeof manifestPin==='string'&&/^[a-f0-9]{64}$/.test(manifestPin));
 check(realpathSync(directory)===directory&&lstatSync(directory).isDirectory());
 check(JSON.stringify(readdirSync(directory).sort())===JSON.stringify([...names,'SHA256SUMS'].sort()));
 const manifest=read(directory,'SHA256SUMS');
 check(sha(manifest)===manifestPin);
 const entries=new Map(names.map(name=>[name,read(directory,name)]));
 check(manifest.equals(Buffer.from(names.map(name=>sha(entries.get(name))+'  '+name+'\n').join(''))));
 const revision=entries.get('REVISION').toString();
 check(/^[a-f0-9]{40}\n$/.test(revision));
 const ref=revision.trim();
 const proxyPath='scripts/authority-proxy.mjs';
 const proxy=git('cat-file','blob',ref+':'+proxyPath);
 check(!proxy.includes(13));
 for(const [role,files] of Object.entries(roles)){
  const expected=git('archive','--format=tar','--prefix='+role+'/',ref,'--',...files);
  const actual=gunzipSync(entries.get(role+'.tar.gz'),{maxOutputLength:4194304});
  check(actual.equals(expected));
  if(role==='insight-authority-proxy'){
   // Git export attributes and checkout line endings must never change the
   // controller relay relative to the exact blob used for its digest pin.
   const entry=spawnSync('/usr/bin/tar',['-xOf','-',role+'/'+proxyPath],
    {input:actual,timeout:5000,env:{LC_ALL:'C'}});
   check(entry.status===0&&!entry.error&&entry.stdout.equals(proxy));
  }
 }
 return {status:'PACKAGE_MATCH_ONLY',revision:ref,proxySha256:sha(proxy),...denied,
  unitDefaults:{node:runtime('/usr/bin/node'),python:runtime('/usr/bin/python3')},
  next:'Verify root-managed Node 24, system Python 3 and systemd unit paths on each target. Keep credentials and enrollment separate.'};
}

if(import.meta.main){
 try{
  check(process.argv.length===4);
  console.log(JSON.stringify(verifyProviderRelease(process.argv[2],process.argv[3])));
 }catch{
  console.log(JSON.stringify({status:'PACKAGE_UNCONFIRMED',...denied}));
  process.exitCode=2;
 }
}
