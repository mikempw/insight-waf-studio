// Only attended, enrolled transports are accepted. No network fallback.
import {isIPv4} from 'node:net';
import {userInfo} from 'node:os';
import {readFileSync,lstatSync,realpathSync} from 'node:fs';
import {spawn,spawnSync} from 'node:child_process';
import {once} from 'node:events';
import {setTimeout as delay} from 'node:timers/promises';
import {createInterface} from 'node:readline';
import {isDeepStrictEqual as same} from 'node:util';
import {original} from '../lib/rc91-original-journal.mjs';
import {sha,protectedFile} from '../lib/rc88-saved-config.mjs';

const check=x=>{if(!x)throw Error('Recovery rehearsal unconfirmed')};
const root=userInfo().homedir+'/.local/state/insight-studio';
const helper=readFileSync(new URL('rc94-isolate.py',import.meta.url),'utf8').replaceAll('\r\n','\n');
const enrolledLinks=new WeakMap();
const labProfiles=['asm,ltm','apm,ltm','afm,asm,avr,gtm,ltm','apm,asm,ltm','cgnat,ltm','fps,ltm','gtm,lc,ltm'];
let moduleBusy=false;
const quote=s=>"'"+s.replaceAll("'","'\\''")+"'";
export function connect(host,sockets,anchor,index){
 const {binding}=original();
 check(binding.inventory===anchor&&[0,1].includes(index));
 const bytes=protectedFile(root+'/rc57-incidents/expectations.json',65536);
 check(sha(bytes)===anchor);
 const {controller,targets}=JSON.parse(bytes);
 check(new Set(sockets).size===3&&sockets.length===3&&host===targets[0].host);
 const link=(n,address)=>{
  const s=sockets[n],st=lstatSync(s);
  check(isIPv4(address)&&realpathSync(s)===s&&st.isSocket()&&st.uid===process.getuid()&&(st.mode&0o077)===0);
  return ['-T','-F','/dev/null','-S',s,'-oBatchMode=yes','-oProxyCommand=false','--','root@'+address];
 };
 const target=targets[index];
 check(target.name==='F5BIGIP'+(index+1)&&/^[0-9a-f:]{17}$/.test(target.mac));
 const result={target,hypervisor:link(2,controller),guest:link(index,target.host)};
 enrolledLinks.set(result,{index,pinned:structuredClone(result)});
 return result;
}
export function observe(link,index,expectedFixture){
 return observeGuest(link,['asm,ltm','apm,ltm'][index],expectedFixture);
}
// Only fixed labels can reach the log. Never forward remote text, enrollment,
// observed addresses or digests, even when the guest returns malformed data.
const readFailures=new Map([[61,'identity'],[62,'ssh-count'],[63,'readiness'],[64,'mcp-state'],
 [65,'running-read'],[66,'saved-read'],[67,'boot-read'],[68,'scope-read'],[69,'modules-read'],[255,'ssh']]);
function releaseFailure(label){
 console.error('Qualification step released-baseline-failed-'+label);
}
function observeGuest({guest,target},expectedModules,expectedFixture,released=false){
 const verify=(ok,label)=>{
  if(!ok&&released)releaseFailure(label);
  check(ok);
 };
 const command=`set -eo pipefail
export LC_ALL=C
test "$(cat /sys/class/net/eth0/address)" = '${target.mac}' || exit 61
test "$(ss -tn state established |awk '$3 ~ /:22$/ {n++}END{print n+0}')" = 1 || exit 62
echo "$SSH_CONNECTION"
tmsh -q show sys ready </dev/null|awk '$1=="config"||$1=="license"||$1=="provision" {if($2=="yes")ok++} END {exit ok!=3}' || exit 63
# Drain the producer under pipefail, even if the match is on the first line.
tmsh -q show sys mcp-state </dev/null|grep full-config-load-succeed >/dev/null || exit 64
tmsh -q -c 'cd /; list recursive' </dev/null|sha256sum|cut -c1-64 || exit 65
sha256sum /config/bigip.conf /config/bigip_base.conf|sha256sum|cut -c1-64 || exit 66
cat /proc/sys/kernel/random/boot_id|sha256sum|cut -c1-64 || exit 67
tmsh -q -c 'cd /;list net vlan recursive;list net self recursive;list ltm node recursive;list ltm pool recursive;list ltm virtual recursive;list ltm virtual-address recursive' </dev/null|wc -c || exit 68
tmsh -q list sys provision level </dev/null|awk '$1=="sys"{m=$3} $1=="level"&&$2!="none"{print m}'|sort|paste -sd, || exit 69
`;
 const r=spawnSync('/usr/bin/ssh',[...guest,'bash -s'],{input:command,stdio:['pipe','pipe','ignore'],encoding:'utf8',timeout:40000,maxBuffer:2048});
 verify(!r.error&&r.status===0,r.error?.code==='ETIMEDOUT'?'timeout':readFailures.get(r.status)??'transport');
 verify(typeof r.stdout==='string','format');
 const [conn,running,saved,boot,count,modules,...extra]=r.stdout.trimEnd().split('\n');
 const [src,port,dst,dport,...rest]=conn.split(' ');
 verify(extra.length===0&&rest.length===0&&isIPv4(src)&&/^\d+$/.test(port)&&dst===target.host&&dport==='22','connection');
 verify(count==='0'||(expectedFixture===running&&/^[1-9][0-9]*$/.test(count)),'scope');
 verify(modules===expectedModules,'modules');
 verify([running,saved,boot].every(s=>/^[a-f0-9]{64}$/.test(s)),'format');
 return {running,saved,boot,modules,src,port:Number(port),dst};
}

export async function isolated(link,index,reference,work,fixture){
 return runIsolated(link,index,reference,work,fixture);
}

// The WAF copy rehearsal remains exclusive to the second enrolled link.
export async function isolatedCopy(link,reference,stage,work){
 const {index,pinned}=enrolledLinks.get(link)??{};
 check(arguments.length===4&&index===1&&same(pinned,link)&&typeof work==='function'&&
  ['provision','guard'].includes(stage)&&reference?.disposableCopy===true&&
  Object.hasOwn(reference,'disposableCopy')&&reference.name==='F5BIGIP2'&&
  reference.target===sha(pinned.target.host)&&reference.modules===(stage==='provision'?'apm,ltm':'asm,ltm')&&
  [reference.config,reference.point,reference.running,reference.saved,reference.boot].every(s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s)));
 return runIsolated(structuredClone(pinned),1,structuredClone(reference),work,undefined,stage);
}

// Separate attended lab scope. The caller owns the cross-process Studio
// reservation. Never accept a fallback target, a recovery fixture, a second
// concurrent slot or an instruction to select an arbitrary host disk.
export async function isolatedModule(link,index,reference,stage,work){
 const enrolled=enrolledLinks.get(link);
 check(arguments.length===5&&!moduleBusy&&enrolled&&enrolled.index===index&&same(enrolled.pinned,link)&&
  ['provision','guard'].includes(stage)&&typeof work==='function'&&reference&&
  Object.getPrototypeOf(reference)===Object.prototype&&
  same(Object.keys(reference).sort(),['boot','config','disposableCopy','modules','name','point','running','saved','target']));
 const pinned=structuredClone(enrolled.pinned),ref=structuredClone(reference);
 check(ref.disposableCopy===true&&ref.name===pinned.target.name&&ref.name==='F5BIGIP'+(index+1)&&
  ref.target===sha(pinned.target.host)&&labProfiles.includes(ref.modules)&&
  [ref.config,ref.point,ref.running,ref.saved,ref.boot].every(s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s)));
 moduleBusy=true;
 try{
  return await runIsolated(pinned,index,ref,work,undefined,stage,true);
 }finally{moduleBusy=false}
}

async function runIsolated(link,index,reference,work,fixture,stage,moduleCopy=false){
 const {guest,hypervisor,target:{id,mac}}=link;
 const readGuest=expected=>stage?observeGuest(link,reference.modules):observe(link,index,expected);
 const before=readGuest(fixture);
 const restored=fixture?{...before,running:reference.running}:before;
 const {config,point,running,saved,boot}=reference;
 check(same({running:fixture||running,saved,boot},{running:before.running,saved:before.saved,boot:before.boot}));
 const {src,port,dst}=before;
 const child=spawn('/usr/bin/ssh',[...hypervisor,'python3 -c '+quote(helper)+(moduleCopy?' module-copy':stage?' disposable-copy':'')],
  {stdio:['pipe','pipe','pipe'],timeout:moduleCopy&&stage==='guard'?965000:600000});
 const closed=once(child,'close');
 child.stdin.on('error',()=>{});
 child.stderr.on('data',b=>{
  for(const line of b.toString().split('\n')){
   const m=/File "<string>", line (\d+)/.exec(line);
   if(m)console.error('Isolation helper line',m[1]);
   if(/^ST94ORIGIN (?:[1-9]|1[0-6]) [0-9]{1,9} (?:received|sent)$/.test(line))console.error(line);
  }
 });
 const stream=createInterface({input:child.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
 const expect=async word=>check((await stream.next()).value===word);
 const confirm=async()=>{child.stdin.write('confirm\n');await expect('ISOLATED')};
 const copy=stage?{disposableCopy:true,stage}:{};
 if(moduleCopy)Object.assign(copy,{modules:reference.modules,target:reference.target});
 child.stdin.write(JSON.stringify({id,mac,slot:index+1,config,point,src,port,dst,...copy})+'\n');
 let result;
 try{
  await expect('ISOLATED');
  // Keep the pre-recovery image check strict. Log only the boundary
  // reached so an isolation race can be distinguished from a dispatch.
  if(fixture)console.error('Recovery phase isolated');
  check(same(before,readGuest(fixture)));
  if(fixture)console.error('Recovery phase snapshot');
  await confirm();
  result=await work(moduleCopy?[...guest]:guest,moduleCopy?[...hypervisor]:hypervisor,confirm);
  if(result?.wave)console.error('Qualification step fixture-closed');
  await confirm();
  if(stage==='provision'){
   check(result?.result==='REQUESTED'&&
    ['restored','provisioningVerified','rollbackVerified','productionApproved','deploymentEnabled'].every(k=>!Object.hasOwn(result,k)||result[k]===false));
  }else check(same(restored,readGuest()));
  if(result?.wave)console.error('Qualification step isolated-baseline-confirmed');
 }finally{
  child.stdin.end('release\n');
  const final=await stream.next();
  const [code]=await closed;
  check(code===0&&final.value==='RESTORED');
  console.error('Host connections restored');
 }
 if(moduleCopy&&stage==='guard'){
  // RESTORED confirms host cleanup. Give the guest one fixed settling
  // interval after bridge reattachment, then require one exact observation.
  await delay(3000);
  const final=observeGuest(link,reference.modules,undefined,true);
  const matched=same(restored,final);
  if(!matched)releaseFailure(['running','saved','boot'].find(k=>restored[k]!==final[k])??'connection');
  check(matched);
 }else if(stage!=='provision')check(same(restored,readGuest()));
 if(result?.wave)console.error('Qualification step released-baseline-confirmed');
 return result;
}
