// The original VEs validated these merges only. Nominal GTM replays below
// are separate offline exercises and give no evidence of actual DNS answers.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {isIP} from 'node:net';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {readReceipt,start} from '../scripts/rc91-review-baseline.mjs';
import {editInspector} from '../scripts/rc91-edit-replay.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {boundMergeRecovery} from '../public/rollback-evidence.mjs';

const profiles=['asm,ltm','apm,ltm'];
const sha=text=>createHash('sha256').update(text).digest('hex');
const digest=value=>sha(JSON.stringify(value));
const factors={empty:'DNS_EMPTY_ANSWER',fallback:'DNS_FALLBACK_ONLY'};

async function dnsHolds(){
 await prepareFull();
 const seen=new Set(),rows=[];
 for(const {part} of start.results){
  const list=selectCases('rc88-full-asm-'+part);
  if(!list.some(c=>/^gtm /m.test(c.text)))continue;
  const r=readReceipt(part);
  assert.deepEqual(list,selectCases('rc88-full-apm-'+part));
  assert.deepEqual([r.part,r.version,r.build,r.status],[part,'17.5.1.6','0.0.25','HOLD']);
  assert.deepEqual(r.profiles.map(p=>p.modules),profiles);
  assert.deepEqual([r.validationOnly,r.unchanged,r.rollbackVerified,r.deploymentEnabled],[true,true,false,false]);
  assert.equal(r.inputs,digest(list.map(c=>sha(c.text))));
  for(const [i,{text,sha256}] of list.entries()){
   // First-use SSLO changes have a separate primary recovery hold.
   if(!/^gtm /m.test(text)||/^sys provision sslo /m.test(text)||seen.has(sha256))continue;
   const pair=r.reports.map(side=>side[i]);
   if(!pair.every(([,result])=>result==='ACCEPTED'))continue;
   assert.deepEqual(pair,[[0,'ACCEPTED'],[0,'ACCEPTED']]);
   assert.equal(sha(text),sha256);
   seen.add(sha256);
   rows.push([part,i,sha256,text]);
  }
 }
 assert.equal(rows.length,595);
 assert.equal(digest(rows.map(r=>r.slice(0,3))),'ceb3b626f7d729e3f54fdadebf59ff56cd2d2bca394f249e23492303715f9822');
 return rows;
}

// Resolve typed Wide IP references from the fixed declarations independently
// of engine findings. Neither detached pools nor service members imply a gap.
function shape(change,id){
 const lines=change.trimEnd().split('\n'),wide=lines.filter(l=>l.startsWith('gtm wideip '));
 if(!wide.length)return 'detached';
 assert.equal(wide.length,1,id);
 const type=wide[0].split(' ')[2],poolLines=lines.filter(l=>l.startsWith('gtm pool '));
 const refs=[...wide[0].split(' pools { ')[1].matchAll(/(\/Common\/\S+) \{/g)].map(m=>m[1]);
 assert.ok(refs.length>0,id);
 assert.equal(new Set(refs).size,poolLines.length,id);
 const kinds=new Set(refs.map(ref=>{
  const prefix='gtm pool '+type+' '+ref+' {';
  const found=poolLines.filter(l=>l.startsWith(prefix));
  assert.equal(found.length,1,id);
  const body=found[0].slice(prefix.length,-1).trim();
  if(!body||/^ttl \d+$/.test(body))return 'empty';
  const fallback=body.match(/^(?:ttl \d+ )?load-balancing-mode fallback-ip fallback-ip (\S+)$/);
  if(fallback){
   assert.ok(['a','aaaa'].includes(type),id);
   assert.equal(isIP(fallback[1]),type==='a'?4:6,id);
   return 'fallback';
  }
  assert.match(body,/\bmembers \{ \/Common\//,id);
  return 'service';
 }));
 assert.equal(kinds.size,1,id);
 return [...kinds][0];
}

function checkFactors(tx,kind,id,text){
 const all=tx.change_report.factors.map(f=>[f.code,f.points]);
 const isAnswer=([code])=>Object.values(factors).includes(code);
 assert.deepEqual(all.filter(isAnswer),factors[kind]?[[factors[kind],30]]:[],id);
 // An AFM overlay is independent of the DNS pool contents. Check the
 // attachment against the submitted text before comparing the old digest.
 const enforced=/^ltm virtual .* fw-enforced-policy \/Common\//m.test(text);
 const staged=/^ltm virtual .* fw-staged-policy \/Common\//m.test(text);
 const visibility=['AFM_BOTH_MODES','AFM_ENFORCEMENT_UNVERIFIED','AFM_STAGE_ONLY','AFM_NO_LISTENER'];
 const expected=enforced?(staged?0:1):staged?2:/^security firewall (?:rule-list|policy) /m.test(text)?3:-1;
 assert.deepEqual(all.filter(([c])=>visibility.includes(c)),expected<0?[]:[[visibility[expected],30]],id);
 return all.filter(f=>!isAnswer(f)&&!visibility.includes(f[0]));
}

test('595 paired forward acceptances preserve their DNS holds and distinguish empty from fallback-only answers',async()=>{
 const {inspect}=editInspector(process.env.RC91_NATIVE_REPLAY==='1','merge');
 const checks=[],extras=[],verified=[],counts={};
 for(const [part,i,h,text] of await dnsHolds()){
  const kind=shape(text,part+' #'+i);
  counts[kind]=(counts[kind]??0)+1;
  for(const m of profiles){
   const id=part+' #'+i+' '+m,original=modeledBaseline(m);
   const tx=await inspect(original,text);
   assert.deepEqual([tx.status,tx.forward_status,tx.rollback_gate.verified,tx.change_report.decision],
    ['REVIEW','REVIEW',false,'BLOCK'],id);
   checks.push([part,i,h,m,tx.status,tx.forward_status,tx.rollback_gate.verified,
    tx.findings.map(f=>f.code),tx.change_report.decision,checkFactors(tx,kind,id,text)]);
   if(!factors[kind])continue;
   const base=modeledBaseline([...m.split(','),'gtm'].sort().join(','));
   const sx=await inspect(base,text),prior=checkFactors(sx,kind,id+' nominal GTM',text);
   extras.push([part,i,h,m,sx.status,sx.rollback_gate.verified,sx.findings.map(f=>f.code),sx.generated_rollback.script??null]);
   assert.equal(sx.rollback_gate.verified,sx.status==='PASS',id);
   if(sx.status==='PASS'){
    assert.ok(await boundMergeRecovery(sx,base,text),id);
    assert.ok(!await boundMergeRecovery(sx,original,text),id);
    verified.push([part,i,h,m,prior]);
   }else assert.equal(sx.status,'REVIEW',id);
  }
 }
 assert.deepEqual(counts,{detached:149,service:258,empty:71,fallback:117});
 assert.deepEqual([checks.length,extras.length,verified.length],[1190,376,232]);
 // Pre-advisory worker 309f56aa. Pin every original finding and earlier
 // factor, supplemental status, inverse bytes and prior passing risks.
 assert.equal(digest(checks),'09f67140e1bd4a2d90657c28b17d67d41dfefaa51456aba0b280441cacc7b2a6');
 assert.equal(digest(extras),'bbb2478e277e3f88b54c64b489d6bc62c8cdbf6688fa9889069939b1de2e540f');
 assert.equal(digest(verified),'d5a93ca07f134b77eca0467c332c2f0332c928f7213dc0fd2d92648fce95c385');
});
