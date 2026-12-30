// Studio planning data, not the SSLO package API. The recorded appliance
// inputs include nominal provisioning only. Derive no provisioning inverse,
// generated objects or execution authority from an offline comparison.
import {taskEvidence} from './task-evidence.mjs';

const check=(ok,message)=>{if(!ok)throw Error(message)};
function fields(value,names){
 const expected=names.split(' ');
 check(value&&typeof value==='object'&&Object.getPrototypeOf(value)===Object.prototype&&
  Reflect.ownKeys(value).length===expected.length&&expected.every(key=>Object.hasOwn(value,key)),
  'Use only the fields in the example. Do not enter an appliance export or credentials.');
}
function path(value){
 check(typeof value==='string'&&/^\/Common\/[A-Za-z][A-Za-z0-9_-]{0,62}$/.test(value),
  'Use a named /Common/ object with letters, digits, underscores or hyphens.');
}
function list(values,validate,min=0){
 check(Array.isArray(values)&&values.length>=min&&values.length<=32,'Provide a bounded list of up to 32 entries.');
 for(const value of values)validate(value);
}
const duplicates=values=>new Set(values.map(x=>x.toLowerCase())).size!==values.length;
function selection(value,choices){
 check(choices.includes(value),'Choose one of '+choices.join(', ')+'.');
}
function freeze(value){
 if(value&&typeof value==='object'){
  for(const part of Object.values(value))freeze(part);
  Object.freeze(value);
 }
 return value;
}
function common(input,kinds,blockers){
 fields(input,'tmos build provisioning inventory before after recovery');
 fields(input.provisioning,'ltm sslo');
 fields(input.recovery,'originalExportAvailable dependenciesPreserved');
 fields(input.inventory,kinds.join(' '));
 for(const [key,value] of [['tmos',input.tmos],['build',input.build]]){
  check(typeof value==='string'&&/^\d{1,3}(?:\.\d{1,3}){1,3}$/.test(value),'Enter the numeric '+key+' value.');
 }
 if(input.tmos!=='17.5.1.6'||input.build!=='0.0.25')blockers.push('The recorded provisioning check covered TMOS 17.5.1.6 build 0.0.25 only.');
 for(const key of ['ltm','sslo']){
  selection(input.provisioning[key],['unknown','none','minimum','nominal','dedicated']);
  if(input.provisioning[key]!=='nominal')blockers.push('Confirm existing nominal '+key.toUpperCase()+' provisioning. Review any level change separately.');
 }
 for(const kind of kinds){
  const values=input.inventory[kind];
  list(values,path);
  if(duplicates(values))blockers.push('Remove ambiguous or duplicate names from '+kind+'.');
 }
 const {originalExportAvailable,dependenciesPreserved}=input.recovery;
 check(typeof originalExportAvailable==='boolean'&&typeof dependenciesPreserved==='boolean',
  'Use true or false for the two recovery checks.');
 if(!originalExportAvailable)blockers.push('Preserve the original SSLO export privately before changing the configuration.');
 if(!dependenciesPreserved)blockers.push('Preserve every original dependency needed for restoration.');
}

const tasks=[
 {
  task:'Topology',keys:'name clientVlan serverVlan securityPolicy',
  inventory:{vlans:['/Common/clients','/Common/servers'],securityPolicies:['/Common/current','/Common/proposed']},
  before:{name:'/Common/edge',clientVlan:'/Common/clients',serverVlan:'/Common/servers',securityPolicy:'/Common/current'},
  edit:{securityPolicy:'/Common/proposed'},
  inspect(state,need,block){
   need('vlans',state.clientVlan);
   need('vlans',state.serverVlan);
   need('securityPolicies',state.securityPolicy);
   if(state.clientVlan.toLowerCase()===state.serverVlan.toLowerCase())
    block('The two-sided topology requires distinct client and server VLANs.');
   return {clientVlan:state.clientVlan,serverVlan:state.serverVlan,securityPolicy:state.securityPolicy};
  },
  restore:'Compare the original VLANs, policy binding and generated objects. Check intercepted and excluded traffic on both sides.'
 },
 {
  task:'Service chain',keys:'name services onFailure',
  inventory:{services:['/Common/inspect_a','/Common/inspect_b']},
  before:{name:'/Common/inspection',services:['/Common/inspect_a'],onFailure:'block'},
  edit:{services:['/Common/inspect_a','/Common/inspect_b']},
  inspect(state,need,block,warn){
   list(state.services,path,1);
   selection(state.onFailure,['block','bypass']);
   if(duplicates(state.services))block('List each inspection service once, in traversal order.');
   for(const service of state.services)need('services',service);
   if(state.onFailure==='bypass')warn('Traffic may skip inspection if a service fails.');
   return {services:state.services.join(' → '),onFailure:state.onFailure};
  },
  restore:'Restore the original service order and failure behavior. Probe each service and repeat an outage and recovery exercise.'
 },
 {
  task:'Security policy',keys:'name rules defaultAction',
  inventory:{chains:['/Common/inspection','/Common/inspection_b']},
  before:{name:'/Common/web',rules:[{host:'app.example.invalid',action:'inspect',chain:'/Common/inspection'}],defaultAction:'block'},
  edit:{rules:[{host:'app.example.invalid',action:'inspect',chain:'/Common/inspection_b'}]},
  inspect(state,need,block,warn){
   selection(state.defaultAction,['block','bypass']);
   if(state.defaultAction==='bypass')block('A catch-all bypass leaves unmatched traffic uninspected. Review this exception separately.');
   list(state.rules,rule=>{
    fields(rule,'host action chain');
    check(typeof rule.host==='string'&&rule.host.length<=253&&rule.host.includes('.')&&
     rule.host.split('.').every(part=>/^[a-z][a-z0-9-]{0,62}$/.test(part)&&!part.endsWith('-')),
     'Enter an exact lowercase host name without a wildcard, protocol or port.');
    selection(rule.action,['inspect','block','bypass']);
    if(rule.action==='inspect')need('chains',rule.chain);
    else{
     check(rule.chain===null,'Only an inspect rule may select a service chain.');
     if(rule.action==='bypass')warn('Confirm the inspection exception for '+rule.host+'.');
    }
   },1);
   if(duplicates(state.rules.map(rule=>rule.host)))block('Use one unambiguous decision per host.');
   return {rules:state.rules.map(r=>r.host+' '+r.action+(r.chain?' '+r.chain:'')).join(', '),defaultAction:state.defaultAction};
  },
  impact(before,after,warnings){
   // Compare only unambiguous exact hosts. Renaming a rule can remove
   // inspection for the original host even if its chain is unchanged.
   if([before,after].some(s=>duplicates(s.rules.map(r=>r.host))))return;
   const proposed=new Map(after.rules.map(r=>[r.host,r.action]));
   for(const {host,action} of before.rules){
    const next=proposed.get(host)??after.defaultAction;
    if(action===next||next==='inspect')continue;
    const decision=(proposed.has(host)?'explicit ':'default ')+next;
    warnings.push(host+' would move from '+action+' to '+decision+'. '+(next==='block'?
     'Confirm that blocking this host is intended or keep its original rule.':
     'Traffic would skip inspection. Keep the original rule or review the exception.'));
   }
  },
  restore:'Restore the previous rule order, chain choices and default decision. Check inspected, bypassed and blocked connections and certificate behavior.'
 }
];

function entry(spec){
 const {task,inventory,before,edit}=spec;
 const historical=taskEvidence('sslo',task);
 const example=freeze({tmos:'17.5.1.6',build:'0.0.25',provisioning:{ltm:'nominal',sslo:'nominal'},inventory,
  before,after:{...before,...edit},recovery:{originalExportAvailable:true,dependenciesPreserved:true}});
 function review(input){
  const blockers=[],changes=[],warnings=[historical.summary,historical.next,
   'Studio checked only the supplied names, settings and recovery statements. No export, package or live service was inspected.'];
  common(input,Object.keys(inventory),blockers);
  function inspect(state,phase){
   fields(state,spec.keys);
   path(state.name);
   const need=(kind,key)=>{
    path(key);
    if(!input.inventory[kind].includes(key))blockers.push(phase+' requires '+key+' in '+kind+'.');
   };
   const explain=message=>phase+' — '+message;
   return spec.inspect(state,need,message=>blockers.push(explain(message)),message=>warnings.push(explain(message)));
  }
  const original=inspect(input.before,'Original configuration'),proposal=inspect(input.after,'Proposed configuration');
  if(input.before.name!==input.after.name)blockers.push('Review one existing object without renaming it.');
  else spec.impact?.(input.before,input.after,warnings);
  const restore=['Confirm the saved export still matches the original topology and the installed SSLO package. Stop on drift.'];
  for(const key of Object.keys(original)){
   if(original[key]===proposal[key])continue;
   changes.push(key+' from '+original[key]+' to '+proposal[key]+'.');
   restore.push('Restore '+key+' on '+input.before.name+' to '+original[key]+'.');
  }
  if(!changes.length)blockers.push('No supported setting differs between the two versions.');
  restore.push(spec.restore,'Compare the restored export and verify service health. No provisioning change is included.');
  return {status:blockers.length?'BLOCK':'REVIEW',changes,warnings,blockers,restore,
   deploymentEnabled:false,productionApproved:false,rollbackVerified:false,nativeVerified:false};
 }
 return Object.freeze({module:'sslo',task,example,review});
}
export const reviews=Object.freeze(tasks.map(entry));
