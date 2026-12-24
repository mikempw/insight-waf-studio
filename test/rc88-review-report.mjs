import assert from 'node:assert/strict';
import first from './rc88-ve-live.json' with {type:'json'};
import repeat from './rc88-ve-repeat.json' with {type:'json'};
import {moduleQueue} from './rc88-module-queue.mjs';
import {serviceQueue} from './rc88-service-queue.mjs';
import {moduleCriteria} from './rc88-module-criteria.mjs';
import {serviceCriteria} from './rc88-service-criteria.mjs';

const [services,modules,servicePlan,modulePlan]=await Promise.all([
 serviceCriteria(),moduleCriteria(),serviceQueue(),moduleQueue()
]);
assert.deepEqual(first.suites,repeat.suites);
assert.deepEqual(first.profiles,repeat.profiles);
assert(first.recordedAt===modules.recordedAt&&repeat.started>first.finished&&first.evidence!==repeat.evidence);
assert(repeat.status==='HOLD'&&repeat.validationOnly&&!repeat.rollbackVerified&&!repeat.deploymentEnabled);
const trials=services.trials, cases=modules.cases;
assert.equal(services.merge.recordedAt,modules.recordedAt);
assert.equal(services.version,modules.version);
assert.equal(services.build,modules.build);
assert.equal(trials.length,47);
assert.equal(cases.length,26);
const originals=[...trials.map(t=>[t.originalDigest,t.modules]),...cases.map(c=>[c.sha256,c.modules])];
assert.equal(new Set(originals.map(row=>JSON.stringify(row))).size,73);
assert.equal(new Set(originals.map(([digest])=>digest)).size,67);
assert(trials.every(t=>t.status==='REVIEW'&&!t.serviceVerified&&!t.rollbackVerified));
assert(cases.every(c=>c.status==='HOLD'));
const matching=trials.filter(t=>t.matchingMerge).length+cases.filter(c=>c.recorded.matching).length;
assert.equal(matching,52);
const out=['# RC.88 VE review checklist','',
  'All 73 cases remain open across 67 distinct original digests. Live merge checks alone do not establish runtime recovery or deployment permission.',
  '', 'TMOS '+modules.version+' build '+modules.build+' · merge observations recorded '+modules.recordedAt,
  '', 'The second attended run on '+repeat.recordedAt+' matched all '+repeat.batches+' validation-only checks. No live change was committed.',
  '', matching+' matching module profiles and '+(73-matching)+' other profiles. Three LDAP cases use templates. A merge observation cannot establish runtime behavior or recovery.',
  '', '## Before any trial',''];
const bullets=rows=>out.push(...rows.map(step=>'- '+step),'');
bullets([...modules.prerequisites,...services.prerequisites]);
const numbers=new Map(originals.map(([digest,profile],i)=>[digest+'/'+profile,i+1]));
const assigned=new Set();
function assign(digest,profile){
 const n=numbers.get(digest+'/'+profile);
 assert.ok(n&&!assigned.has(n));
 assigned.add(n);
 return n;
}
const ids=list=>list.map(n=>'['+n+'](#case-'+n+')').join(', ');
out.push('## Corrected service trials','',
 'The 47 service warnings map to '+servicePlan.tests.length+' distinct corrected trials and one extra rate test. '+
 servicePlan.scope,'',
 '| Trial | Modules | Task | Review cases | Prior removal of candidate objects |',
 '| --- | --- | --- | --- | --- |');
for(const t of servicePlan.tests){
 const cases=t.requests.map(r=>assign(r.originalDigest,t.modules));
 out.push('| '+t.alternativeIndex+' | '+t.modules+' | '+t.task+' | '+ids(cases)+' | '+
  (t.alternativeRemoval?'Recorded':'Unproven')+' |');
}
out.push('','Prior object removal alone does not establish restored traffic. Trial numbers identify the original lab fixtures.','');
for(const e of servicePlan.extra)out.push('Extra test for trial '+e.forAlternative+'. '+e.purpose,'');
const actions={
 SEPARATE_APM_PLAN:'Verify as a separate APM + LTM plan',
 LDAP_BIND_AND_RESTORE:'Verify LDAP bind, revocation and restoration with test credentials',
 EXPLICIT_PRIOR_ONLY:'Capture the effective prior setting and prove undo',
 OMIT_IF_NOMINAL:'Confirm nominal state and omit a redundant change',
 FIRST_USE_BLOCKED:'Keep first provisioning blocked until the prior state can be restored',
 FILTER_RESTORE_REQUIRED:'Prove filter recovery after commit',
 DIFFERENT_PROVISIONING:'Use an approved matching module profile and verify object visibility'
};
out.push('## Module and platform trials','',
 'The 26 remaining cases contain '+modulePlan.proposals.length+' distinct declarations. A separate APM plan cannot qualify the original profile.','',
 '| Required check | Count | Review cases |','| --- | ---: | --- |');
for(const [key,count] of Object.entries(modulePlan.totals)){
 const group=modulePlan.proposals.flatMap(p=>p.originals.filter(r=>r.next===key).map(r=>assign(p.sha256,r.modules)));
 assert.equal(group.length,count);
 assert.ok(actions[key]);
 out.push('| '+actions[key]+' | '+count+' | '+ids(group.sort((a,b)=>a-b))+' |');
}
assert.equal(assigned.size,73);
out.push('','## Recovery after each service trial','');
bullets(services.restoration);
let id=0;
function section(label,profile,match,hash){
  id++;
  out.push('<a id="case-'+id+'"></a>','','### '+id+'. '+label,'',profile+' · '+(match?'matching':'different')+' merge profile · HOLD','',
    'Original digest `'+hash+'`','');
}
for(const t of trials){
  section(t.task+' #'+t.originalIndex,t.modules,t.matchingMerge,t.originalDigest);
  out.push('Candidate digest `'+t.alternativeDigest+'`','',
    'Original `'+JSON.stringify(t.original)+'` → candidate `'+JSON.stringify(t.corrected)+'`','',
    'Offline flow model `'+t.flow+'` · observed traffic `'+t.traffic+'`','');
  bullets(t.checks);
}
for(const c of cases){
  section(c.family+' · '+c.source,c.modules,c.recorded.matching,c.sha256);
  out.push('Offline control `'+c.offline+'` · recorded recovery `'+c.recorded.recovery+'`','');
  bullets(c.required);
}
console.log(out.join('\n'));
