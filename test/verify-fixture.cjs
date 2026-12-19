// Test loader only. Stop every live CLI invocation at the executable boundary.
// Local transaction verification still executes the real Rust binary.
const cp=require('node:child_process'),fs=require('node:fs'),crypto=require('node:crypto'),assert=require('node:assert/strict');
const orig=cp.execFile;
cp.execFile=function(file,args,opts,done){
 if(!file.endsWith('/bigip-offline'))return orig.apply(this,arguments);
 const base=fs.readFileSync('offline/examples/bigip.conf','utf8').replace(/ltm rule [^]*?\n}\n/,'').replace(/    rules .*\n/,'');
 const hash=crypto.createHash('sha256').update(base).digest('hex');
 const send=obj=>setImmediate(()=>done({code:2},JSON.stringify(obj)));
 if(args[0]==='lab-probe'){
   assert.equal(args[1],'fixture@192.0.2.52');
   return send({status:'REVIEW',sent:0,base,profile:{ha:'Standalone',permission_probe:'read-and-discard',target:'17.5.1.6',build:'0.0.25',ltm_level:'nominal',ltm_sha256:hash}});
 }
 if(args[0]==='compare-on-trusted-device'){
   assert.equal(fs.readFileSync(args[1],'utf8'),base);assert.equal(fs.readFileSync(args[2],'utf8'),'modify ltm pool /Common/blue monitor /Common/http');
   assert.equal(args.at(-1),'--transaction');
   return send({mode:'trusted-comparison',status:'REVIEW',same_baseline_verified:true,agreement:'BOTH_PASS',native_verified:true,device:{status:'NATIVE_PASS',unchanged:true},offline:{rollback_gate:{verified:true}}});
 }
 assert.equal(args[0],'transaction');
 return orig.apply(this,arguments);
};
require('node:module').syncBuiltinESMExports();
