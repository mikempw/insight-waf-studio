// Public information only. The request is for comparison, never a trust root.
import {createHash} from 'node:crypto';
import {readFileSync,lstatSync,realpathSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {isDeepStrictEqual} from 'node:util';
import {exactFields} from '../lib/incident-review.mjs';
import {compareCandidate} from '../lib/disposition-broker.mjs';

const hash=b=>createHash('sha256').update(b).digest('hex');
const valid=h=>typeof h==='string'&&/^[a-f0-9]{64}$/.test(h);
const requireValid=ok=>{if(!ok)throw Error('Enrollment unavailable')};
const roles=['observer','reviewer','disposition','broker','coordinator'];

export function assemble(input,requestPin,recordsPin){
 requireValid(valid(requestPin)&&valid(recordsPin)&&exactFields(input,['request','records']));
 const {request,records}=input;
 requireValid(exactFields(request,['schema','purpose','csrSha256','binding'])&&request.schema===1&&
  request.purpose==='controller-enrollment'&&valid(request.csrSha256)&&
  exactFields(request.binding,['inventory','journalDigest','pair'])&&
  exactFields(records,['csrSha256','binding','roles'])&&exactFields(records.roles,roles));
 requireValid(hash(JSON.stringify(request))===requestPin&&hash(JSON.stringify(records))===recordsPin&&
  records.csrSha256===request.csrSha256&&isDeepStrictEqual(request.binding,records.binding));
 const {inventory,journalDigest,pair}=records.binding;
 const policy={inventory,journalDigest,pair,...Object.fromEntries(roles.map(role=>[role,records.roles[role]]))};
 const bytes=Buffer.from(JSON.stringify(policy));
 const result=compareCandidate(bytes,request.binding);
 requireValid(result.sha256===hash(bytes));
 return bytes;
}

async function request(){
 requireValid(process.platform==='linux'&&process.getuid()!==0);
 const {original}=await import('./rc88-admission.mjs');
 const {withControllerLock}=await import('../lib/rc88-controller-lock.mjs');
 const before=original();
 return withControllerLock(before.path,()=>{
  const path='/etc/insight-studio/proxy.csr',st=lstatSync(path);
  requireValid(realpathSync(path)===path&&st.uid===0&&st.isFile()&&st.nlink===1&&
   !(st.mode&0o022)&&st.size>0&&st.size<=16384);
  const csr=readFileSync(path);
  const run=spawnSync('/usr/bin/openssl',['req','-verify','-noout'],{input:csr,encoding:'utf8',
   timeout:5000,env:{PATH:'/usr/bin:/bin'}});
  requireValid(run.status===0&&run.stderr.trim()==='Certificate request self-signature verify OK');
  requireValid(before.summary.quarantined===2&&before.summary.controllerHolds===0&&
   before.summary.dispositions===0&&isDeepStrictEqual(before,original()));
  return Buffer.from(JSON.stringify({schema:1,purpose:'controller-enrollment',
   csrSha256:hash(csr),binding:before.binding}));
 });
}

if(import.meta.main)try{
 const [action,...pins]=process.argv.slice(2);
 requireValid(process.versions.node.split('.')[0]==='24');
 if(action==='request'&&!pins.length)process.stdout.write(await request());
 else{
  requireValid(action==='assemble'&&pins.length===2);
  let n=0;const chunks=[];
  for await(const part of process.stdin){n+=part.length;requireValid(n<=8192);chunks.push(part)}
  const raw=Buffer.concat(chunks),input=JSON.parse(raw);
  requireValid(Buffer.from(JSON.stringify(input)).equals(raw));
  process.stdout.write(assemble(input,...pins));
 }
}catch{
 console.error('HOLD. Enrollment material unconfirmed. No policy installed.');
 process.exitCode=2;
}
