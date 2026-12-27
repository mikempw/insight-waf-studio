// Opt-in, server-side operator for a single enrolled standalone BIG-IP.
// The browser never selects a transport, credentials, probe, or inverse.
import {userInfo} from 'node:os';
import {lstatSync,realpathSync,readFileSync} from 'node:fs';
import {DatabaseSync} from 'node:sqlite';
import {get} from 'node:http';
import {settings} from './studio-live.mjs';
import {hash} from '../lib/live-verify.mjs';
import {planQualification} from '../lib/plan-qualification.mjs';
import {requirePlan as check} from '../lib/verified-plan.mjs';
import {callPlan} from '../lib/plan-mcp.mjs';

export function servicePolicy(text){
 const cfg=JSON.parse(text);
 check(cfg&&Object.keys(cfg).sort().join(',')==='after,before'&&
  [cfg.before,cfg.after].every(x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x)),'PROBE_POLICY');
 return cfg;
}
function sample(host,expected){
 return new Promise(resolve=>{
  let bytes=0;
  const parts=[];
  const req=get({host,family:4,port:80,path:'/',agent:false,headers:{Connection:'close'}},res=>{
   res.on('data',b=>{bytes+=b.length;if(bytes>1048576)req.destroy();else parts.push(b)});
   res.on('end',()=>resolve(res.complete&&res.statusCode===200&&bytes>0&&bytes<=1048576&&hash(Buffer.concat(parts))===expected));
   res.on('error',()=>resolve(false));
  });
  const timer=setTimeout(()=>req.destroy(),2500);
  req.on('error',()=>resolve(false));
  req.on('close',()=>{clearTimeout(timer);resolve(false)});
 });
}
let busy=false;
export async function runPlan(action,args,user,valid){
 check(!busy,'BUSY');
 busy=true;
 try{
  const {uid,homedir}=userInfo();
  check(process.platform==='linux'&&process.arch==='x64'&&uid>0&&planQualification(),'ENGINE');
  const dir=homedir+'/.insight-studio-live';
  check(/^\/[A-Za-z0-9_./-]+$/.test(dir),'ENROLLMENT');
  function safe(name){
   const path=name?dir+'/'+name:dir;
   const s=lstatSync(path);
   check(s.uid===uid&&realpathSync(path)===path&&(s.mode&0o7777)===(name?0o600:0o700)&&
    (name?s.isFile()&&s.nlink===1:s.isDirectory()),'ENROLLMENT');
   return [s.dev,s.ino].join('/');
  }
  const read=name=>{safe(name);return readFileSync(dir+'/'+name,'utf8')};
  function enroll(){
   safe();
   const cfg=settings(read('target.json'));
   const hosts=read('known_hosts').trim(),policy=servicePolicy(read('plan-service.json'));
   check(hosts.startsWith(cfg.management+' ')&&!/[\r\n]/.test(hosts),'HOST');
   return {...cfg,policy,file:safe('live.sqlite'),target:hash(JSON.stringify([cfg,hosts]))};
  }
  const current=enroll(),{target,management,service,policy}=current;
  const actor=hash(JSON.stringify([user,policy]));
  const guest=['-T','-F','/dev/null','-oBatchMode=yes','-oStrictHostKeyChecking=yes',
   '-oUserKnownHostsFile='+dir+'/known_hosts','-oGlobalKnownHostsFile=/dev/null','-oUpdateHostKeys=no',
   '-oForwardAgent=no','-oClearAllForwardings=yes','-oConnectTimeout=10','--',current.user+'@'+management];
  const db=new DatabaseSync(dir+'/live.sqlite');
  try{
   const result=await callPlan(action,args,{guest,db,actor,target,
    confirm(){check(valid()&&JSON.stringify(current)===JSON.stringify(enroll()),'ENROLLMENT_CHANGED')},
    async probe(phase){
     for(let i=0;i<16;i++)if(!await sample(service,policy[phase]))return false;
     return true;
    }});
   return {...result,management,service,probeChanges:policy.before!==policy.after};
  }finally{db.close()}
 }finally{busy=false}
}
