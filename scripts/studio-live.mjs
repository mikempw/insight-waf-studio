// Linux operator entry point. No HTTP endpoint, raw commands, embedded keys
// or request-supplied targets. One enrolled account owns the local journal.
import {userInfo} from 'node:os';
import {readFileSync,lstatSync,realpathSync,writeFileSync} from 'node:fs';
import {isIPv4} from 'node:net';
import {get} from 'node:http';
import {DatabaseSync} from 'node:sqlite';
import {createHash} from 'node:crypto';
import {qualification} from '../lib/live-qualification.mjs';
import {ledger,request,serveLocal} from '../lib/live-priority.mjs';

const hash=data=>createHash('sha256').update(data).digest('hex');
const check=(ok,message='ENROLLMENT')=>{if(!ok)throw Error(message)};
export function sample(address){
 return new Promise(resolve=>{
  // A delayed event loop can deliver buffered data before the timer fires.
  // Include setup and stop accepting responses at the two-second boundary.
  const deadline=performance.now()+2000;
  let settled=false,body='';
  function finish(value){if(!settled){settled=true;clearTimeout(timer);resolve(value)}}
  function fail(){finish('?');req.destroy()}
  const req=get({host:address,family:4,path:'/',port:80,agent:false,headers:{Connection:'close'}},res=>{
   res.on('error',()=>finish('?'));
   if(res.statusCode!==200||performance.now()>=deadline)return fail();
   res.on('data',bytes=>{
    if(performance.now()>=deadline||body.length+bytes.length>1)return fail();
    body+=bytes.toString();
   });
   res.on('end',()=>finish(res.complete&&performance.now()<deadline&&['A','B'].includes(body)?body:'?'));
  });
  const timer=setTimeout(fail,Math.max(0,Math.ceil(deadline-performance.now())));
  req.on('error',()=>finish('?'));
  req.on('close',()=>finish('?'));
 });
}
export function input(args){
 const [action,id,accept]=args;
 check((action==='review'&&args.length===1)||(action==='deploy'&&args.length===3&&accept==='--accept-priority-shift')||
  (action==='rollback'&&args.length===2),'USAGE');
 return request(action,id);
}
export function settings(data){
 const cfg=JSON.parse(data);
 check(cfg&&Object.keys(cfg).sort().join(',')==='management,service,user');
 check(isIPv4(cfg.management)&&isIPv4(cfg.service)&&cfg.management!==cfg.service);
 check(typeof cfg.user==='string'&&/^[a-zA-Z_][a-zA-Z0-9_.-]{0,31}$/.test(cfg.user));
 return cfg;
}
export async function run(params){
 const {uid,homedir}=userInfo();
 check(process.platform==='linux'&&process.arch==='x64'&&uid>0&&Number(process.versions.node.split('.')[0])>=24,'PLATFORM');
 process.umask(0o077);
 const release=qualification();
 check(release.ready,'EVIDENCE');
 const dir=homedir+'/.insight-studio-live';
 check(/^\/[A-Za-z0-9_./-]+$/.test(dir));
 function safe(path,directory=false){
  const s=lstatSync(path);
  check(s.uid===uid&&realpathSync(path)===path&&(s.mode&0o7777)===(directory?0o700:0o600)&&
   (directory?s.isDirectory():s.isFile()&&s.nlink===1));
  return [s.dev,s.ino].join('/');
 }
 const config=dir+'/target.json',pin=dir+'/known_hosts',storage=dir+'/live.sqlite';
 const enrollment=()=>{
  safe(dir,true);safe(config);safe(pin);
  const bytes=readFileSync(config);
  const cfg=settings(bytes);
  const hosts=readFileSync(pin,'utf8').trim();
  check(hosts.startsWith(cfg.management+' ')&&!/[\r\n]/.test(hosts));
  return {...cfg,target:hash(JSON.stringify([cfg,hosts]))};
 };
 const {target,management,service:address,user}=enrollment();
 // Enroll explicitly so a missing journal cannot silently start another history.
 if(params===null){
  writeFileSync(storage,'',{flag:'wx',mode:0o600,flush:true});
  return {status:'ENROLLED',target};
 }
 const file=safe(storage);
 const db=new DatabaseSync(storage);
 try{
  const guest=['-T','-F','/dev/null','-oBatchMode=yes','-oStrictHostKeyChecking=yes',
   '-oUserKnownHostsFile='+pin,'-oGlobalKnownHostsFile=/dev/null','-oUpdateHostKeys=no',
   '-oForwardAgent=no','-oClearAllForwardings=yes','-oConnectTimeout=10','--',user+'@'+management];
  const result=await serveLocal(params,{target,address,guest,journal:ledger(db),
   profile:(modules,pin)=>release.profiles[modules]===pin,
   confirm(){check(safe(storage)===file&&enrollment().target===target,'ENROLLMENT_CHANGED')},
   async probe(){
    let responses='';
    for(let i=0;i<16;i++)responses+=await sample(address);
    return responses;
   }});
  return {target,management,service:address,...result,
   guidance:result.status==='REVIEWED'?
    'Review the target and traffic shift from A to B. Approval expires in five minutes. An incorrect inverse was rejected as expected. Save the receipt for rollback.':
    result.status==='RETAINED'?'Running configuration changed. Keep the receipt for rollback. The startup configuration is unchanged.':
    result.status==='RESTORED'?'Original configuration and service verified.':'Service verification failed. Studio verified restoration.'};
 }finally{db.close()}
}
if(import.meta.main){
 try{
  const args=process.argv.slice(2);
  const data=await run(args.length===1&&args[0]==='init'?null:input(args));
  console.log(JSON.stringify(data,null,2));
  if(data.status==='RECOVERED_FAILURE')process.exitCode=1;
 }catch(e){
  const reason=/^[A-Z_]{2,40}$/.test(e.message)?e.message:'UNCONFIRMED';
  console.error(JSON.stringify({status:'HOLD',reason,
   action:reason==='USAGE'?'Use init, review, deploy RECEIPT --accept-priority-shift, or rollback RECEIPT.':
    'Inspect the current target and private journal before retrying. Never replay an uncertain write.'}));
  process.exitCode=2;
 }
}
