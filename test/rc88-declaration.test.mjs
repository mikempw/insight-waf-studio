import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {declarationReview} from '../public/declaration-review.mjs';
import {warningExamples} from '../public/verified-alternatives.mjs';
import {mergeExamples} from '../public/merge-examples.mjs';
import {asm34} from './rc34-asm.mjs';

const worker={TextEncoder,TextDecoder,atob,postMessage:r=>worker.result=r};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),worker);
async function checkDeclaration(change,access){
 const base='sys global-settings { hostname lab.example.invalid }\n'+(access?'sys provision apm { level nominal }\n':'');
 worker.result=null;
 await worker.onmessage({data:{mode:1,strict:true,base,change,network:'',target:'17.5.1.6'}});
 return worker.result;
}

function el(tag,textContent=''){
 return {tag,textContent,children:[],isConnected:true,
  setAttribute(k,v){this[k]=v;},
  append(...xs){this.children.push(...xs);},
  replaceChildren(...xs){this.children=xs;this.textContent='';},
  focus(){this.focused=true;},
  setSelectionRange(a,b){this.selected=this.value.slice(a,b);},
  all(){return [this,...this.children.flatMap(x=>typeof x==='string'?[]:x.all())];},
  text(){return this.all().map(x=>x.textContent).join(' ');}};
}
function editor(key,verify=checkDeclaration){
 const content=el('section');
 const [module,task]=key.split('/');
 const drafts=new Map();
 declarationReview({content,module,task,el,verifier:{checkDeclaration:verify},drafts});
 const input=content.all().find(x=>x.tag==='textarea');
 const report=content.all().find(x=>x.role==='status');
 const check=content.all().find(x=>x.textContent==='Check declaration offline');
 return {input,report,drafts,run(value){input.value=value;input.oninput();return check.onclick();}};
}

test('edited versions of all 47 warnings identify the affected object and select its exact source line without offering appliance evidence',async()=>{
 const advice={
  MONITOR_ZERO:'positive interval',
  POOL_PRIORITY_CAPACITY:'eligible members',
  RATE_MASK_SCOPE:'address family',
  ASM_ASSOCIATION:'allowed and disallowed',
  ASM_DISABLED:'intentional bypass'
 };
 const codes=new Set();
 let count=0;
 for(const key of ['ltm/Pool monitor','ltm/Create pool','ltm/Create virtual server','asm/Policy attachment']){
  const {input,report,drafts,run}=editor(key);
  for(const {text} of warningExamples(key)){
   const edited='# customer draft 🔎\n'+text.replaceAll('qa_','custom_');
   await run(edited);
   assert.match(report.text(),/No appliance result is attached/);
   assert.match(report.text(),/Rollback is unverified/);
   assert.doesNotMatch(report.text(),/MCPD accepted|Try verified alternative|Offline model passed/);
   const finding=worker.result.findings.find(f=>Object.hasOwn(advice,f.code));
   assert.ok(finding);
   codes.add(finding.code);
   assert.ok(report.text().includes(finding.object));
   assert.ok(report.text().includes(advice[finding.code]));
   const jump=report.all().find(x=>x.textContent==='Select line '+finding.line+' · '+finding.code);
   jump.onclick();
   assert.ok(input.focused);
   assert.equal(input.selected,edited.split('\n')[finding.line-1]);
   assert.ok(input.selected.includes('custom_'));
   assert.equal(input.value,edited);
   assert.equal(drafts.get(key),edited);
   input.focused=false;
   input.oninput();
   jump.onclick();
   assert.equal(input.focused,false);
   count++;
  }
 }
 assert.equal(count,47);
 assert.deepEqual([...codes].sort(),Object.keys(advice).sort());
});

test('the generic declaration panel holds the known WAF mode mismatch and distinguishes edited proposals',async()=>{
 const transparent=asm34[12].text;
 for(const key of ['asm/Policy attachment','ltm/Create virtual server']){
  const {report,run}=editor(key);
  await run(transparent);
  assert.equal(worker.result.status,'PASS');
  assert.match(report.text(),/Declaration blocked/);
  assert.match(report.text(),/Fixture 44.*transparent.*blocking/);
  assert.doesNotMatch(report.text(),/Offline model passed|No appliance result|View modeled rollback/);
  for(const change of [transparent.trimEnd(),transparent.replaceAll('qa_','new_'),transparent.replace('blocking-mode disabled','blocking-mode   disabled')]){
   await run(change);
   assert.match(report.text(),/Review required/);
   assert.match(report.text(),/No appliance result is attached/);
   assert.match(report.text(),/Check the effective WAF mode/);
   assert.doesNotMatch(report.text(),/Fixture 44|Offline model passed|View modeled rollback/);
  }
  await run(asm34[0].text);
  assert.match(report.text(),/Offline model passed/);
  assert.doesNotMatch(report.text(),/Fixture 44|Check the effective WAF mode/);
 }
 const forged=editor('asm/Policy attachment',async text=>{
  const result=await checkDeclaration(text,false);
  result.change_report.sha256.proposal=asm34[12].sha256;
  return result;
 });
 await forged.run(asm34[0].text);
 assert.doesNotMatch(forged.report.text(),/Fixture 44|Offline model passed/);
 assert.match(forged.report.text(),/Rollback is unverified/);
});

test('findings beyond six remain accessible while noncandidate and invalid lines have no jump action',async()=>{
 const findings=Array.from({length:6},()=>({code:'OTHER',source:'baseline',line:1}));
 findings.push({code:'ASM_DISABLED',source:'candidate',line:2},
  {code:'INVALID',source:'candidate',line:3},{code:'ROLLBACK_REQUIRED',source:'rollback',line:1});
 const {input,report,run}=editor('asm/Policy attachment',async()=>({status:'FAIL',findings,finding_count:11}));
 await run('first\nlast');
 const more=report.all().find(x=>x.tag==='details');
 assert.match(more.text(),/Show 3 more findings/);
 assert.match(more.text(),/intentional bypass/);
 assert.match(report.text(),/9 of 11 findings/);
 const buttons=report.all().filter(x=>x.tag==='button');
 assert.equal(buttons.length,1);
 buttons[0].onclick();
 assert.equal(input.selected,'last');
});

test('only a bound worker result can show a passing declaration or the generated inverse',async()=>{
 for(const key of ['apm/Access profile','asm/Policy attachment','ltm/iRule']){
  const sample=mergeExamples.find(x=>x.tasks.includes(key)).text;
  const edited=sample+' ';
  const {run,report}=editor(key);
  await run(edited);
  assert.match(report.text(),/Offline model passed/);
  assert.match(report.text(),/View modeled rollback/);
  assert.match(report.text(),/No appliance result is attached/);
  const result=worker.result;
  for(const alter of [r=>r.target_version='17.5.1.5',r=>delete r.change_report.decision,
    r=>r.change_report.decision='BLOCK',r=>r.generated_rollback.script+=' ',
    r=>r.change_report.sha256.baseline='0'.repeat(64),r=>r.change_report.sha256.proposal='0'.repeat(64),
    r=>r.finding_count=1,r=>r.findings.push({code:'UNKNOWN'})]){
   const changed=structuredClone(result);
   alter(changed);
   const e=editor(key,async()=>changed);
   await e.run(edited);
   assert.match(e.report.text(),/Rollback is unverified/);
   assert.doesNotMatch(e.report.text(),/Offline model passed|View modeled rollback/);
  }
 }
});
