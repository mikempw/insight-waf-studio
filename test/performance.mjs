// Deterministic synthetic traffic only. No Studio, controller or network required.
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {compare,samplePolicy} from '../public/traffic.mjs';
import {openAudit} from '../audit.mjs';

const runs=20;
function bench(label,run){
  run();
  const samples=[];
  for(let i=0;i<runs;i++){
    const start=performance.now();
    run();
    samples.push(performance.now()-start);
  }
  samples.sort((a,b)=>a-b);
  const p=q=>Number(samples[Math.ceil(runs*q)-1].toFixed(2));
  console.log(JSON.stringify({label,runs,medianMs:p(.5),p95Ms:p(.95)}));
  return p(.95);
}
const routes=1000;
function policy(limit){
  const doc=JSON.parse(samplePolicy(limit));
  const rule=doc.policy.urls[0];
  doc.policy.urls=Array.from({length:routes},(_,i)=>({...rule,name:'/orders/'+i}));
  return JSON.stringify(doc);
}
const original=policy(4),candidate=policy(2);
for(const n of [100,1000,2000]){
  const capture=JSON.stringify(Array.from({length:n},(_,i)=>({
    path:'/orders/'+i%routes,method:'POST',contentType:'application/json',
    body:{items:i%2?[1,2,3]:[1]}
  })));
  const p95=bench(n+' requests, 1000 URLs per policy',()=>{
    const result=compare(original,candidate,capture);
    assert.deepEqual([result.cases.length,result.newBlocks,result.changed,result.review,result.lostBlocks],[n,n/2,n/2,0,0]);
  });
  assert.ok(p95<20000,'Comparison exceeded the wizard time budget');
}
const dir=mkdtempSync(join(tmpdir(),'studio-bench-'));
try{
  const audit=openAudit(dir,{});
  try{
    for(let n=1;n<=5000;n++){
      audit.record({user:'fixture',role:'operator'},'plan','success',String(n));
      if(n===1000||n===5000)bench(n+' events, verified report',()=>{
        const page=audit.report({days:0});
        assert.deepEqual([page.total,page.items.length,page.next,page.items[0].seq],[n,250,n-249,n]);
      });
    }
  }finally{audit.close()}
}finally{rmSync(dir,{force:true,recursive:true})}
