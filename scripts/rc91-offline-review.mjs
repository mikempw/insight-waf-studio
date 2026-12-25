// Fixed local sample for the two prospective recovery plans. Never run a
// caller's command. Executing the pinned descriptor keeps validation tied
// to the inspected binary even if the original pathname is replaced.
import {spawnSync} from 'node:child_process';
import {closeSync,constants as C,openSync,readFileSync} from 'node:fs';
import {sha} from '../lib/rc88-saved-config.mjs';
import {priorityDigests} from '../lib/pool-priority-adapter.mjs';
const check=ok=>{if(!ok)throw Error('Offline review unavailable')};
const engine='d1c39f4ac3470e37537b10df2f56942324f53a01887f04ed64648041fd34bc47';
const base=`ltm node /Common/qa_backend_a { address 198.18.78.4 }
ltm node /Common/qa_backend_b { address 198.18.78.5 }
ltm pool /Common/qa_origin {
 members {
  /Common/qa_backend_a:8443 { address 198.18.78.4 priority-group 10 }
  /Common/qa_backend_b:8443 { address 198.18.78.5 priority-group 5 }
 }
 min-active-members 1
 monitor /Common/http
}
`;

export function reviewPriority(){
 const path=new URL('../offline/bin/linux-x86_64/bigip-offline',import.meta.url);
 const fd=openSync(path,C.O_RDONLY|C.O_NOFOLLOW);
 try{
  check(sha(readFileSync(fd))===engine);
  const command=n=>'modify ltm pool /Common/qa_origin members modify { /Common/qa_backend_b:8443 { priority-group '+n+' } }';
  check(sha(command(15))===priorityDigests.proposal&&sha(command(5))===priorityDigests.inverse);
  for(const [from,to,restore] of [[5,15,5],[15,5,15],[7,15,5]]){
   const rollback=command(restore);
   const job={operation:'verify',mode:'transaction',strict:true,target:'17.5.1.6',
    base:base.replace('priority-group 5','priority-group '+from),change:command(to),rollback};
   const r=spawnSync('/proc/self/fd/3',['review','-'],{stdio:['pipe','pipe','ignore',fd],
    input:JSON.stringify(job),env:{},timeout:800,maxBuffer:131072});
   check(!r.error&&!r.signal);
   const result=JSON.parse(r.stdout);
   const gate=result.rollback_gate;
   check(result.applied===false&&result.native_verified===false&&gate.required===true&&gate.source==='supplied');
   if(from===restore){
    check(r.status===0&&result.status==='PASS'&&gate.verified===true&&gate.status==='VERIFIED'&&
     result.generated_rollback.matches_baseline===true&&result.generated_rollback.script.trimEnd()===rollback);
   }else{
    check(r.status===1&&result.status==='FAIL'&&gate.verified===false&&gate.status==='BLOCKED'&&
     result.findings.some(f=>f.code==='ROLLBACK_INCOMPLETE'));
   }
  }
  return 'MODELED_PAIR_AND_DRIFT';
 }finally{closeSync(fd)}
}
