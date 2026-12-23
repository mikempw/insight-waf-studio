// Test loader only. Stop every live CLI invocation at the executable boundary.
// Local transaction verification still executes the real Rust binary.
const cp=require('node:child_process'),fs=require('node:fs'),crypto=require('node:crypto'),assert=require('node:assert/strict');
const orig=cp.execFile;
cp.execFile=function(file,args,opts,done){
 if(!file.endsWith('/bigip-offline'))return orig.apply(this,arguments);
 const base=fs.readFileSync('offline/examples/bigip.conf','utf8').replace(/ltm rule [^]*?\n}\n/,'').replace(/    rules .*\n/,'');
 const hash=crypto.createHash('sha256').update(base).digest('hex');
 const profile={ha:'Standalone',permission_probe:'read-and-discard',target:'17.5.1.6',build:'0.0.25',ltm_level:'nominal',ltm_sha256:hash,schema:'bigip-offline/lab-v1',account_sha256:'1'.repeat(64),
   network_sha256:'2'.repeat(64),running_sha256:'3'.repeat(64)};
 const profile_sha256=crypto.createHash('sha256').update(JSON.stringify(profile,Object.keys(profile).sort())).digest('hex');
 const send=obj=>setImmediate(()=>done({code:2},JSON.stringify(obj)));
 if(args[0]==='lab-probe'){
   assert.equal(args[1],'fixture@192.0.2.52');
   return send({status:'REVIEW',sent:0,base,profile});
 }
 if(args[0]==='compare-on-trusted-device'){
   assert.equal(fs.readFileSync(args[1],'utf8'),base);assert.equal(fs.readFileSync(args[2],'utf8'),'modify ltm pool /Common/blue monitor /Common/http');
   assert.equal(args.at(-1),'--transaction');
   const local=JSON.parse(cp.execFileSync(file,['transaction',args[1],args[2],'--strict','--target','17.5.1.6'],opts));
   const device={status:'NATIVE_PASS',unchanged:true,native_verified:true,profile_sha256};
   return send({mode:'trusted-comparison',forward_comparison_status:'PASS',status:'REVIEW',same_baseline_verified:true,agreement:'BOTH_PASS',native_verified:true,device,rehearsal:device,offline:local});
 }
 assert.equal(args[0],'transaction');
 return orig.apply(this,arguments);
};
require('node:module').syncBuiltinESMExports();
