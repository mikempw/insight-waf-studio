import assert from 'node:assert/strict';

// Synthetic test data only. These are not running exports or deployable inverses.
const retained='sys global-settings { hostname retained.example.invalid }\n'+
 'ltm node /Common/retained_rc44 { address 192.0.2.241 }\n';
const previous=new Map([
 ['sys ntp','servers { old.example.invalid }'],
 ['sys provision sslo','level none'],
 ['analytics global-settings','offbox-protocol tcp offbox-tcp-addresses { 192.0.2.19 } offbox-tcp-port 515'],
 ['sys url-db download-schedule urldb','status true']
]);

export async function checkpoint(worker,id,change){
 // Corpus generators put each header at column zero. Rust independently
 // parses each prefix and must confirm the number of changed declarations.
 const parts=change.split(/(?=^[a-z][a-z0-9 ./_-]* \{)/gmi);
 const keys=parts.map(p=>/^([a-z0-9 ./_-]+) \{/i.exec(p)?.[1]);
 assert.ok(keys.every(Boolean),id);
 const saved=keys.filter(k=>previous.has(k)).map(k=>k+' { '+previous.get(k)+' }\n').join('');
 const base=retained+saved;
 const drift=text=>text.replace('192.0.2.241','192.0.2.242');
 async function check(prefix,network,target,reason,count){
  worker.result=null;
  await worker.onmessage({data:{mode:13,strict:true,base,change:prefix,network,target}});
  const r=worker.result;
  assert.equal(r.reason,reason,id+' '+JSON.stringify(r));
  assert.equal(r.status,reason==='MATCH'?'REVIEW':'FAIL',id);
  assert.equal(r.matches_baseline,reason==='MATCH',id);
  assert.equal(r.restored_objects,count,id);
  assert.equal(r.native_verified,false,id);
  assert.equal(r.rollback_gate.required,true,id);
  assert.equal(r.rollback_gate.verified,false,id);
  assert.equal(r.rollback_gate.status,'BLOCKED',id);
 }
 let prefix='';
 for(const [i,part] of parts.entries()){
  const incomplete=i===0?base:retained+prefix;
  prefix+=part;
  const post=retained+prefix;
  await check(prefix,base,post,'MATCH',i+1);
  await check(prefix,drift(base),post,'BASELINE_DRIFT',0);
  await check(prefix,base,drift(post),'POST_CHANGE_DRIFT',0);
  await check(prefix,base,incomplete,'POST_CHANGE_DRIFT',0);
 }
 return {prefixes:parts.length,updated:keys.filter(k=>previous.has(k)).length};
}
