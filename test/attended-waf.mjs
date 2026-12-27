// Test-only controller for the two RC.46 ASM fixtures. The enclosing MCP
// operation binds the grant and owns isolation. No user policy is accepted.
import {readFileSync,lstatSync,realpathSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {isIPv4} from 'node:net';
import {isDeepStrictEqual as same} from 'node:util';
import {runInNewContext} from 'node:vm';
import {hash} from '../lib/live-verify.mjs';
import {nativePath,openGuest} from '../lib/plan-runtime.mjs';
import {explicitGuardPreflight,explicitCreate,explicitDelete,explicitScope} from './attended-waf-explicit.mjs';
import {asm34} from './rc34-asm.mjs';

const read=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');
const check=(ok,code='WAF_SCOPE')=>{if(!ok)throw Error(code)};
const undo=['delete ltm virtual /Common/qa_service','delete ltm policy /Common/qa_enforce',
 'delete asm policy /Common/qa_guard','delete ltm pool /Common/qa_pool',
 'delete ltm profile server-ssl /Common/qa_guard_tls','delete ltm node /Common/qa_a','delete ltm node /Common/qa_b'];
const rows=[0,12].map(i=>({id:'17.5.1.6/0.0.25/asm,ltm/'+asm34[i].sha256,text:asm34[i].text,undo,modules:'asm,ltm'}));
export const wafScope='f08a9cd181ce5d2f41fc7fa13940f97bfc8b7ce0d957b0abc79081a01466672d';
const ids=[32,44,'create',32];
const modes=['enabled','enabled','disabled','enabled'];
const digests=rows.map(row=>hash(row.text));

// Strict offline checks use a fresh standalone model. Device verification
// and readback below are separate requirements for each replacement.
export async function guardPreflight(){
 await explicitGuardPreflight();
 check(hash(JSON.stringify([wafScope,explicitCreate,explicitDelete,wafScope]))===explicitScope);
 check(hash(JSON.stringify(rows))===wafScope&&
  rows[0].text.replace('blocking-mode enabled','blocking-mode disabled')===rows[1].text);
 const ctx={TextEncoder,TextDecoder,atob,postMessage:tx=>ctx.tx=structuredClone(tx)};
 runInNewContext(read('../public/offline-worker.js'),ctx);
 for(const [i,{text:change,id}] of rows.entries()){
   check(id.endsWith('/'+digests[i])&&!/['\r\0]|@EPHEMERAL@/.test(change));
   const target='17.5.1.6',base='sys global-settings { hostname lab.example.invalid }\n',rollback=undo.join('\n');
   const input=JSON.stringify({operation:'verify',mode:'merge',base,change,rollback,target,strict:true});
   const r=spawnSync(nativePath,['review','-'],{input,encoding:'utf8',env:{},timeout:15000,windowsHide:true});
   check(!r.error&&r.status===0,'WAF_NATIVE');
   ctx.tx=null;
   await ctx.onmessage({data:{mode:9,base,change,strict:true,target:target+'\n'+rollback,network:''}});
   const tx=ctx.tx;
   check(same(tx,JSON.parse(r.stdout))&&tx.status==='PASS'&&tx.rollback_gate.verified&&
    tx.manual_rollback?.matches_baseline===true&&tx.generated_rollback?.matches_baseline===true&&
    tx.change_report.sha256.proposal===digests[i]&&tx.change_report.sha256.rollback===hash(rollback)&&
    !tx.change_report.coverage_gaps&&!tx.findings.length,'WAF_OFFLINE');
 }
}
function program({boot,running,saved}){
 const rc46=read('rc46-lab.sh');
 const start=rc46.indexOf('reconcile_asm(){'),end=rc46.indexOf('finish(){',start);
 check(start>0&&end>start&&rc46.slice(start,end).includes('\ncleanup(){'));
 const interactive=read('../offline/src/interactive.sh')
  .replace('coproc LAB { /bin/script','coproc LAB { timeout -k 2 35 /bin/script')
  .replace('stty cols 2048; tmsh -q','stty cols 2048; timeout --foreground -k 1 30 tmsh -q');
 check(interactive.includes('timeout -k 2 35')&&interactive.includes('timeout --foreground'));
 return [read('../offline/src/probe.sh'),interactive,'exec 3<&0 </dev/null',
  'boot='+boot,'running='+running,'saved='+saved,read('../lib/live-guard.sh'),'(',
  'objects=('+undo.map(cmd=>"'"+cmd.slice(7)+"'").join(' ')+')',
  'hashes=('+digests.join(' ')+')',
  'blobs=('+rows.map(r=>Buffer.from(r.text).toString('base64')).join(' ')+')',
  rc46.slice(start,end),"create='"+explicitCreate+"'","remove='"+explicitDelete+"'",
  "declaration="+hash(rows[1].text.split('\n')[1]+'\n'),
  read('attended-waf-export.sh'),read('attended-waf.sh'),')'].join('\n');
}
export async function guard(guest,client,confirm,reference){
 check((reference.name==='F5BIGIP1'&&!Object.hasOwn(reference,'disposableCopy')||
  reference.name==='F5BIGIP2'&&reference.disposableCopy===true)&&reference.modules==='asm,ltm'&&
  [reference.boot,reference.saved,reference.running].every(h=>typeof h==='string'&&/^[a-f0-9]{64}$/.test(h)));
 const address=guest.at(-1)?.slice(5),socket=guest[4];
 check(isIPv4(address)&&hash(address)===reference.target&&
  same(guest,['-T','-F','/dev/null','-S',socket,'-oBatchMode=yes','-oProxyCommand=false','--','root@'+address]));
 const stat=lstatSync(socket);
 check(realpathSync(socket)===socket&&stat.isSocket()&&stat.uid===process.getuid()&&(stat.mode&0o077)===0);
 await guardPreflight();
 await confirm();
 const child=openGuest(guest,program(reference)),closed=once(child,'close');
 const lines=createInterface({input:child.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
 const events=[];
 try{
   for(const [i,id] of ids.entries()){
     for(const [want,answer] of [['VERIFIED '+id,'LOAD'],[id===44?'MISMATCH disabled enabled':'READBACK '+modes[i],'REMOVE'],['RESTORED '+id,null]]){
       let {done,value}=await lines.next();
       while(!done&&/^SHAPE (VIRTUAL|POLICY|ASM) [a-zA-Z0-9_ /{}-]{1,140}$/.test(value)){
         console.error(value);
         ({done,value}=await lines.next());
       }
       check(!done&&value===want,'WAF_'+want.split(' ')[0]+'_'+id);
       events.push(value);
       console.error("WAF event",value);
       await confirm();
       if(answer)child.stdin.write(answer+'\n');
     }
   }
   child.stdin.end();
   check((await lines.next()).done&&(await closed)[0]===0,'WAF_FINISH');
 }finally{
   child.stdin.end();
   const [code]=await closed;
   if(code!==0)console.error('WAF trial exit',code);
 }
 return {result:'OBSERVED',status:'OBSERVED',cleanup:true,productionApproved:false,deploymentEnabled:false,
  version:'17.5.1.6',build:'0.0.25',modules:reference.modules,scope:wafScope,fixtures:ids,
  proposals:digests,blockingModes:modes,events,inPlaceEdit:false,policyContentVerified:false,trafficVerified:false,
  explicitScope,detachedCreate:hash(explicitCreate),detachedDelete:hash(explicitDelete),exportModeCompared:true,
  rejectedForDeployment:{fixture:44,requested:'disabled',observed:'enabled'}};
}
