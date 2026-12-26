// The original VEs validated these merges only. Source and port replays below
// are separate offline exercises and give no evidence of actual packet handling.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {readReceipt,start} from '../scripts/rc91-review-baseline.mjs';
import {editInspector} from '../scripts/rc91-edit-replay.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';

const profiles=['asm,ltm','apm,ltm'];
const sha=text=>createHash('sha256').update(text).digest('hex');
const digest=value=>sha(JSON.stringify(value));
const factors={enforced:'AFM_ENFORCEMENT_UNVERIFIED',staged:'AFM_STAGE_ONLY',both:'AFM_BOTH_MODES',detached:'AFM_NO_LISTENER'};

async function firewallHolds(){
 await prepareFull();
 const seen=new Set(),rows=[];
 for(const {part} of start.results){
  const list=selectCases('rc88-full-asm-'+part);
  if(!list.some(c=>/^security firewall /m.test(c.text)))continue;
  const r=readReceipt(part);
  assert.deepEqual(list,selectCases('rc88-full-apm-'+part));
  assert.deepEqual([r.part,r.version,r.build,r.status],[part,'17.5.1.6','0.0.25','HOLD']);
  assert.deepEqual(r.profiles.map(p=>p.modules),profiles);
  assert.deepEqual([r.validationOnly,r.unchanged,r.rollbackVerified,r.deploymentEnabled],[true,true,false,false]);
  assert.equal(r.inputs,digest(list.map(c=>sha(c.text))));
  for(const [i,{text,sha256}] of list.entries()){
   // First-use SSLO and DNS changes have separate primary recovery holds.
   if(!/^security firewall /m.test(text)||/^gtm /m.test(text)||/^sys provision sslo /m.test(text)||seen.has(sha256))continue;
   const pair=r.reports.map(side=>side[i]);
   if(!pair.every(([,result])=>result==='ACCEPTED'))continue;
   assert.deepEqual(pair,[[0,'ACCEPTED'],[0,'ACCEPTED']]);
   assert.equal(sha(text),sha256);
   seen.add(sha256);
   rows.push([part,i,sha256,text]);
  }
 }
 assert.equal(rows.length,398);
 assert.equal(digest(rows.map(r=>r.slice(0,3))),'4f8a654c9b22e970fd1b1e480f135971ca5144f4b23b6b0f0eec7d1daa771c34');
 return rows;
}

// Determine attachment mode by following references. Some detached firewall
// proposals also contain unrelated listeners.
function attachment(text,id){
 const policies=[...text.matchAll(/^security firewall policy (\S+)/gm)].map(m=>m[1]);
 const listeners=text.split('\n').filter(l=>l.startsWith('ltm virtual ')&&l.includes(' fw-'));
 if(!listeners.length)return {kind:'detached',requests:[]};
 assert.equal(listeners.length,1,id);
 const [line]=listeners,refs={};
 for(const [,mode,target] of line.matchAll(/ fw-(enforced|staged)-policy (\S+)/g)){
  assert.equal(refs[mode],undefined,id);
  assert.equal(policies.filter(p=>p===target).length,1,id);
  refs[mode]=target;
 }
 assert.ok(refs.enforced||refs.staged,id);
 const kind=refs.enforced&&refs.staged?'both':refs.enforced?'enforced':'staged';
 const [,destination,port]=line.match(/ destination \/Common\/(\S+)[:.](\d+) /);
 const protocol=line.match(/ ip-protocol (\S+)/)[1];
 const vlan=line.match(/ vlans \{ (\S+)/)?.[1];
 const subnet=line.match(/ source (\S+)/)?.[1];
 const prefix=subnet==='203.0.113.0/24'?'203.0.113.':subnet==='2001:db8:3::/64'?'2001:db8:3::':
  destination.includes(':')?'2001:db8:5::':'192.0.2.';
 const clients=text.includes('addresses { 192.0.2.17 }')?[17,18]:[8,9];
 const requests=clients.map(host=>({source:prefix+host,destination,protocol,port:Number(port),source_port:50000,
  ...(vlan?{vlan}:{}),...(protocol==='tcp'?{hostname:'shop.example.invalid',uri:'/shop/cart'}:{})}));
 return {kind,requests,refs,listener:line.split(' ')[2]};
}

function checkHold(tx,kind,id){
 assert.deepEqual([tx.status,tx.forward_status,tx.rollback_gate.verified,tx.change_report.decision],
  ['REVIEW','REVIEW',false,'BLOCK'],id);
 const all=tx.change_report.factors.map(f=>[f.code,f.points]);
 const visibility=([code])=>Object.values(factors).includes(code);
 assert.deepEqual(all.filter(visibility),[[factors[kind],30]],id);
 return all.filter(f=>!visibility(f));
}

function checkTrace(flow,service,req,id){
 assert.equal(flow.review,true,id);
 const tr=flow.after,fw=tr.firewall;
 assert.equal(tr.virtual,service.listener,id);
 for(const k of ['source','destination','port','protocol','source_port','vlan'])
  assert.equal(flow.request[k],req[k]??'',id);
 assert.deepEqual([fw.native_verified,fw.traffic_verified],[false,false],id);
 assert.ok(tr.warnings.some(w=>/AFM provisioning/i.test(w)),id);
 for(const mode of ['enforced','staged']){
  const target=service.refs[mode],entry=fw[mode];
  if(!target){assert.equal(entry,null,id);continue;}
  assert.equal(entry.policy,target,id);
  assert.ok(entry.reason.trim(),id);
  if(entry.status==='MATCH'){
   assert.ok(entry.rule&&['accept','accept-decisively','drop','reject'].includes(entry.action),id);
  }else{
   assert.ok(['NO_MATCH','UNRESOLVED'].includes(entry.status),id);
   assert.deepEqual([entry.action,entry.rule],[null,null],id);
  }
 }
 // Staged rules alone never suppress the configured downstream candidate.
 const e=fw.enforced;
 const stop=!e?null:e.status!=='MATCH'?'UNRESOLVED_FIREWALL':
  e.action==='drop'?'AFM_DROP':e.action==='reject'?'AFM_REJECT':null;
 if(stop){
  assert.equal(tr.outcome,stop,id);
  assert.deepEqual([tr.pool,tr.members,tr.waf],[null,[],undefined],id);
 }else assert.ok(['POOL','UNRESOLVED_POLICY'].includes(tr.outcome),id);
 return tr;
}

// Mutate a fixed proposal locally. No appliance result applies to these edits.
async function checkUnsafeProfiles(inspect,text,request){
 const tls='defaults-from /Common/serverssl';
 const bad=[
  ['missing parent',text.replace(tls,'defaults-from /Common/no_server')],
  ['extra setting',text.replace(tls,tls+' renegotiation disabled')],
  ['wrong context',text.replace('context serverside','context clientside')],
  ['duplicate option',text.replace(tls,tls+' '+tls)],
  ['shadowed server parent','ltm profile server-ssl /Common/serverssl { renegotiation disabled }\n'+text],
  ['shadowed HTTP','ltm profile http /Common/http { insert-xforwarded-for enabled }\n'+text],
  ['shadowed client SSL','ltm profile client-ssl /Common/clientssl { renegotiation disabled }\n'+text],
  ['access alias','apm profile access /Common/http { access-policy /Common/st91_ap log-settings { /Common/default-log-setting } }\n'+text],
  ['missing policy',text.replace('access-policy /Common/st91_ap log-settings','access-policy /Common/absent log-settings')],
  ['wrong policy type',text.replace('type access-policy','type unknown')],
  ['missing log settings',text.replace('log-settings { /Common/default-log-setting }','')],
  ['inactive WAF',text.replace(' active policy-type',' inactive policy-type')],
  ['SSL profile collision','ltm profile client-ssl /Common/st91_guard_tls { defaults-from /Common/clientssl }\n'+text],
  ['server name collision','ltm profile http /Common/st91_guard_tls { defaults-from /Common/http }\n'+text],
  ['access profile collision','ltm profile http /Common/st91_access { defaults-from /Common/http }\n'+text]
 ];
 for(const [label,change] of bad){
  assert.notEqual(change,text,label);
  for(const modules of profiles){
   const tx=await inspect(modeledBaseline(modules),change,undefined,JSON.stringify(request));
   const tr=tx.flow?.after;
   assert.notEqual(tx.status,'PASS',label);
   if(!tr){
    assert.equal(tx.status,'FAIL',label);
    continue;
   }
   assert.equal(tr.pool,null,label);
   assert.equal(tr.waf.status,'UNRESOLVED',label);
   assert.equal(tr.waf.candidate_pool,null,label);
   assert.notEqual(tr.waf.conditional_on_access,true,label);
   assert.equal(tr.waf.enforcement_verified,false,label);
  }
 }
}

test('398 paired AFM acceptances retain original holds and distinguish staged, enforced and detached rules',async()=>{
 const {inspect}=editInspector(process.env.RC91_NATIVE_REPLAY==='1','merge');
 const checks=[],traces=[],modes={},outcomes={},waf={};
 let controls=false;
 for(const [part,i,h,text] of await firewallHolds()){
  const service=attachment(text,part+' #'+i),kind=service.kind;
  if(part==='stacks'&&i===14){
   await checkUnsafeProfiles(inspect,text,service.requests[0]);
   controls=true;
  }
  modes[kind]=(modes[kind]??0)+1;
  for(const m of profiles){
   const id=part+' #'+i+' '+m,base=modeledBaseline(m),tx=await inspect(base,text);
   checks.push([part,i,h,m,tx.status,tx.forward_status,tx.rollback_gate.verified,
    tx.findings.map(f=>f.code),tx.change_report.decision,checkHold(tx,kind,id)]);
   for(const request of service.requests){
    const sx=await inspect(base,text,undefined,JSON.stringify(request));
    const key=id+' '+request.source,prior=checkHold(sx,kind,key);
    assert.deepEqual(sx.findings,tx.findings,key);
    const tr=checkTrace(sx.flow,service,request,key);
    outcomes[tr.outcome]=(outcomes[tr.outcome]??0)+1;
    if(tr.outcome==='UNRESOLVED_POLICY'){
     // An ASM-only action can identify a candidate without proving delivery.
     assert.match(text,/controls \{ asm \}/,key);
     assert.equal(tr.waf.enforcement_verified,false,key);
     assert.equal(tr.waf.native_verified,false,key);
     assert.equal(tr.pool,null,key);
     assert.equal(tr.waf.status,'SELECTED',key);
     assert.equal(tr.waf.candidate_pool,tr.default_pool,key);
     assert.ok(tr.waf.candidate_pool,key);
     const access=text.includes('apm profile access ');
     if(access){
      assert.equal(tr.access.status,'EMPTY',key);
      assert.equal(tr.access.authentication_verified,false,key);
      assert.equal(tr.access.native_verified,false,key);
      assert.equal(tr.waf.conditional_on_access,true,key);
      assert.ok(tr.warnings.some(w=>/conditional on access/i.test(w)),key);
     }else assert.notEqual(tr.waf.conditional_on_access,true,key);
     const mode=access?'conditional':'standalone';
     waf[mode]=(waf[mode]??0)+1;
    }
    traces.push([part,i,h,m,request.source,tr.virtual,tr.outcome,tr.pool,tr.firewall,prior]);
   }
  }
 }
 assert.deepEqual(modes,{enforced:173,staged:73,both:4,detached:148});
 assert.deepEqual([checks.length,traces.length],[796,1000]);
 assert.deepEqual(outcomes,{POOL:546,UNRESOLVED_POLICY:144,AFM_DROP:250,UNRESOLVED_FIREWALL:56,AFM_REJECT:4});
 assert.ok(controls);
 assert.deepEqual(waf,{standalone:104,conditional:40});
 // Pin prior worker ff0865fb findings, factor values and individual client
 // results. A new advisory must not silently alter rule or pool selection.
 assert.equal(digest(checks),'4cd4f427069f4f312983ff1ee6f12744c3ac8db057833f38aec2494ae6bf429d');
 assert.equal(digest(traces),'61cafd242f08074cb62a8e613b99fa139847a3a39f40827d1d086b6e0adfe9a0');
});
