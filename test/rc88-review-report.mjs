import assert from 'node:assert/strict';
import first from './rc88-ve-live.json' with {type:'json'};
import repeat from './rc88-ve-repeat.json' with {type:'json'};
import {moduleCriteria} from './rc88-module-criteria.mjs';
import {serviceCriteria} from './rc88-service-criteria.mjs';

const [services,modules]=await Promise.all([serviceCriteria(),moduleCriteria()]);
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
out.push('## Recovery after each service trial','');
bullets(services.restoration);
let id=0;
function section(label,profile,match,hash){
  out.push('### '+(++id)+'. '+label,'',profile+' · '+(match?'matching':'different')+' merge profile · HOLD','',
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
