import {udpRow107} from '../lib/udp107-qualification.mjs';
import {pairedLdap107,ldap107,pairedWafGraph107,wafGraph107,pairedWafSignature107,wafSignature107} from '../public/ve-scope107.mjs';
// Build-time cross-check. Each fixed proposal has historical VE evidence.
// A group here is neither a new general-purpose operation nor a claim of
// packaged deployment coverage on Windows, Linux and Docker.
import {isDeepStrictEqual as same} from 'node:util';
import {compileProposal,inverseLines} from '../lib/verified-plan.mjs';
import {requireExtendedQualification} from '../lib/extended-qualification.mjs';
import {pairedState} from '../lib/paired107.mjs';
import {catalog,prepare} from '../public/change-wizard.mjs';
import {pairedUdp107,pairedWaft107,pairedAttachment107,ve107Command,ve107Form,ve107Profile,ve107Proposal} from '../public/ve-scope107.mjs';
import {file107Dispatch,file107Proposal,pairedFileFamilies} from '../public/file-scope107.mjs';

const selections=[
 ['cache',['ltm-dns','Cache']],
 ['resolver',['ltm-dns','Resolver']],
 ['app',['app','Application service']],
 ['dos',['afm','DoS profile'],['security','DoS protection']],
 ['linked',['apm','Access policy'],['apm','Access profile']],
 ['filter',['swg','URL filter']],
 ['bot',['security','Bot defense']]
];
const active=['apm','asm','ltm'];
const levels=new Map(active.map(id=>[id,'nominal']));
const check=ok=>{if(!ok)throw Error('FIXED_GROUP_MISMATCH')};
const identity=({module,task})=>[module,task];

function group(family,choices){
 const first=ve107Form(...choices[0]);
 const {change,undo,scope}=first;
 const rows=compileProposal(change);
 // Both DoS labels select one command. The two access tasks form one
 // ordered transaction and have to be undone together, profile first.
 check(same(rows.map(identity),family==='dos'?choices.slice(0,1):choices));
 check(rows.every(row=>row.family===(['filter','bot'].includes(family)?'protection':'paired107')));
 check(rows.map(row=>row.command).join('\n')===change&&same(inverseLines(rows,undo),undo.split('\n')));
 check(requireExtendedQualification(rows)===true&&ve107Command(change)===first);
 for(const choice of choices){
  const form=ve107Form(...choice);
  check(form.family===family&&form.change===change&&form.undo===undo&&form.scope===scope&&
   form.separate===!['filter','bot'].includes(family)&&ve107Proposal(form.rows)===form);
  check(same(form.rows.map(identity),family==='linked'?choices:[choice]));
  const {changes,holds,rollbackOrder}=prepare(form.rows,levels);
  check(!holds.length&&same(changes.map(identity),form.rows.map(identity))&&
   changes.every(row=>row.adapter.mode==='fixed')&&same(changes.map(row=>row.command),form.commands)&&
   form.commands.join('\n')===change&&same(rollbackOrder,changes.map(row=>row.key).reverse()));
 }
 return {family,tasks:choices.map(([module,task])=>({module,task})),change,undo,scope};
}

export function pairedGroups107(){
 const offered=catalog.flatMap(([module,,...tasks])=>tasks.filter(task=>ve107Form(module,task)&&!ve107Form(module,task).merge&&!['attach','udp','waft','wafgraph','wafsig','ldap'].includes(ve107Form(module,task).family)).map(task=>[module,task]));
 const groups=[];
 if(same(ve107Profile,active)&&offered.length===9){
  for(const [family,...choices] of selections){
   if(!choices.every(choice=>offered.some(entry=>same(entry,choice))))continue;
   try{groups.push(group(family,choices))}catch{/* Omit the entire affected group. */}
  }
 }
 const rowCount=groups.reduce((n,group)=>n+group.tasks.length,0);
 const verified=rowCount===9&&groups.length===7&&new Set(groups.map(group=>group.change)).size===7;
 return {verified,active:[...active],level:'nominal',rowCount,groups,
  limitation:'Exact proposals on disposable VE copies only. Each requires an enrolled target check. These observations do not establish application behavior or coverage on every packaged platform.'};
}

// File selections have different provisioning and proof requirements.
// Their single-line dispatch IDs must never appear as CLI commands.
const fileSelections=[
 ['rule',['ltm','iRule'],['irules','Rule reference']],
 ['template',['app','Template']],
 ['lsn',['cgnat','LSN pool']],
 ['napt',['cgnat','Translation settings']],
 ['fps',['fps','Protection profile']],
 ['link',['lc','Link']],
 ['request',['apm','Per-request policy']]
];
const profiles=[['asm','ltm'],['apm','ltm']];
const linkProfiles=[['gtm','ltm']];
const fpsProfiles=[['fps','ltm']];
const carrierProfiles=[['cgnat','ltm']];
const carrier=family=>['lsn','napt'].includes(family);
function fileGroup(family,choices){
 const allowed=family==='request'?[profiles[1]]:family==='link'?linkProfiles:family==='fps'?fpsProfiles:carrier(family)?carrierProfiles:profiles;
 const entry=file107Dispatch('studio-file107-'+family);
 check(entry.family===family&&same(entry.choices.map(identity),choices));
 const {id,merge,undo,scope}=entry;
 check(ve107Command(id)===ve107Form(...choices[0]));
 for(const choice of choices){
  const form=ve107Form(...choice);
  check(form.family===family&&form.id===id&&form.change===id&&form.merge===merge&&form.undo===undo&&
   form.scope===scope&&same(form.commands,[])&&same(form.rows.map(identity),[choice])&&
   file107Proposal(form.rows)===entry&&ve107Proposal(form.rows)===form);
  const rows=compileProposal(form.id);
  check(rows.length===1&&rows[0].family==='paired107'&&rows[0].id===family&&rows[0].command===id&&
   same(identity(rows[0]),choices[0])&&rows[0].merge===merge&&rows[0].key===entry.key&&
   same(inverseLines(rows,undo),['request','link'].includes(family)?undo.split('\n'):[undo]));
  for(const profile of allowed){
   const provisioned=new Map(profile.map(name=>[name,'nominal']));
   if(family==='link'){
    check(prepare(form.rows,provisioned).holds.length>0);
    provisioned.set('lc','none');
   }
   const {changes,holds,rollbackOrder}=prepare(form.rows,provisioned);
   const [row]=changes;
   check(!holds.length&&changes.length===1&&same(identity(row),choice)&&row.adapter.mode==='fixed'&&
    row.adapter.extension&&!row.adapter.apply&&row.command===null&&row.previewFormat==='bigip.conf'&&
    row.preview===merge&&row.rollbackPreview===undo&&same(rollbackOrder,[row.key]));
   for(const held of [false,true]){
    const state='STUDIO107 '+family+' '+profile.join(',')+' '+(held?'PRESENT':'ABSENT')+' COMPLETE\n';
    check(pairedState(rows,state,held)===true);
   }
  }
  const alternatives=[...profiles,...carrierProfiles,...fpsProfiles,...linkProfiles].filter(profile=>!allowed.includes(profile));
  for(const conflicting of [active,['ltm'],['afm','asm','ltm'],['asm','fps','ltm'],['gtm','lc','ltm'],...alternatives]){
   check(prepare(form.rows,new Map(conflicting.map(name=>[name,'nominal']))).holds.length>0);
   let rejected=false;
   try{pairedState(rows,'STUDIO107 '+family+' '+conflicting.join(',')+' ABSENT COMPLETE\n',false)}
   catch{rejected=true}
   check(rejected);
  }
  check(requireExtendedQualification(rows)===true);
 }
 return {family,tasks:choices.map(([module,task])=>({module,task})),merge,undo,scope,...(family==='request'||family==='link'||family==='fps'||carrier(family)?{profiles:allowed.map(p=>[...p])}:{})};
}

export function pairedFiles107(){
 const groups=[];
 const enabled=[...pairedFileFamilies];
 const offered=catalog.flatMap(([module,,...tasks])=>tasks.filter(task=>ve107Form(module,task)?.merge).map(task=>[module,task]));
 for(const [family,...choices] of fileSelections){
  if(!enabled.includes(family)||!choices.every(choice=>offered.some(entry=>same(entry,choice))))continue;
  try{groups.push(fileGroup(family,choices))}catch{/* A missing receipt excludes every alias of this file. */}
 }
 const rowCount=groups.reduce((n,group)=>n+group.tasks.length,0);
 const complete=groups.length===enabled.length&&offered.length===rowCount;
 const status=!complete?'HOLD':enabled.length?'VERIFIED':'DISABLED';
 return {status,verified:status==='VERIFIED',enabled,profiles:[...profiles,...(enabled.some(carrier)?carrierProfiles:[]),...(enabled.includes('fps')?fpsProfiles:[]),...(enabled.includes('link')?linkProfiles:[])].map(p=>[...p]),level:'nominal',rowCount,groups,
  limitation:'Only the exact detached files listed here are covered on standalone VE copies. Each requires an enrolled target check. Traffic, arbitrary merge files and packaged delivery are outside this evidence.'};
}

// A listener edit is neither a file creation nor one of the original
// seven fixed groups. It must qualify separately on both service profiles.
export function pairedAttachmentGroup107(){
 const enabled=pairedAttachment107;
 const offered=catalog.flatMap(([module,,...tasks])=>tasks.filter(task=>ve107Form(module,task)?.family==='attach').map(task=>[module,task]));
 const groups=[];
 if(enabled===true&&same(offered,[['irules','Rule attachment']])){
  try{
   const first=ve107Form(...offered[0]);
   const {change,undo,scope}=first;
   const rows=compileProposal(change);
   check(rows.length===1&&rows[0].family==='paired107'&&rows[0].id==='attach'&&!rows[0].create&&
    same(identity(rows[0]),offered[0])&&same(inverseLines(rows,undo),[undo]));
   check(first.separate===false&&first.merge===undefined&&first.rows.length===1&&same(first.commands,[change])&&
    ve107Command(change)===first&&ve107Proposal(first.rows)===first);
   for(const profile of profiles){
    const {changes,holds,rollbackOrder}=prepare(first.rows,new Map(profile.map(name=>[name,'nominal'])));
    const [row]=changes;
    check(!holds.length&&changes.length===1&&same(identity(row),offered[0])&&row.adapter.mode==='fixed'&&
     row.adapter.extension&&!row.adapter.apply&&row.command===change&&row.rollbackPreview===undo&&same(rollbackOrder,[row.key]));
    for(const held of [false,true]){
     const state='STUDIO107 attach '+profile.join(',')+' '+(held?'PRESENT':'ABSENT')+' COMPLETE\n';
     check(pairedState(rows,state,held)===true);
    }
   }
   for(const conflict of [active,['ltm'],['asm'],...carrierProfiles,...fpsProfiles]){
    check(prepare(first.rows,new Map(conflict.map(name=>[name,'nominal']))).holds.length>0);
    let rejected=false;
    try{pairedState(rows,'STUDIO107 attach '+conflict.join(',')+' ABSENT COMPLETE\n',false)}
    catch{rejected=true}
    check(rejected);
   }
   check(requireExtendedQualification(rows)===true);
   groups.push({family:'attach',tasks:[{module:'irules',task:'Rule attachment'}],change,undo,scope});
  }catch{/* A missing receipt cannot authorize an attachment. */}
 }
 const verified=groups.length===1;
 return {enabled,verified,status:verified?'VERIFIED':enabled===false&&!offered.length?'DISABLED':'HOLD',
  profiles:profiles.map(p=>[...p]),level:'nominal',rowCount:groups.length,groups};
}

// One standalone direct WAF create on the ASM/LTM profile. Keep this out
// of the seven original command groups and the file-merge selections.
export function pairedWafGraphGroup107(){
 const enabled=pairedWafGraph107,groups=[],profiles=[['asm','ltm']];
 const form=ve107Form('asm','Policy attachment');
 if(enabled&&form===wafGraph107){
  try{
   const {change,undo,scope}=form;
   check(ve107Proposal(form.rows)===form&&ve107Command(change)===form);
   const rows=compileProposal(change);
   const {changes,holds}=prepare(form.rows,new Map(profiles[0].map(name=>[name,'nominal'])));
   check(holds.length===0&&changes.length===1&&changes[0].command===null&&changes[0].preview===form.preview&&
    changes[0].rollbackPreview===undo&&same(changes[0].adapter.reviewDependencies,profiles[0])&&
    !changes[0].adapter.apply&&rows.length===1&&rows[0].id==='wafgraph'&&
    same(inverseLines(rows,undo),undo.split('\n'))&&requireExtendedQualification(rows)===true);
   groups.push({family:'wafgraph',tasks:[{module:'asm',task:'Policy attachment'}],change,undo,scope});
  }catch{/* New receipts and a matching operation are required. */}
 }
 const verified=groups.length===1;
 return {enabled,verified,status:verified?'VERIFIED':!enabled&&!form?'DISABLED':'HOLD',
  profiles,level:'nominal',rowCount:groups.length,groups};
}
export function pairedWafSignatureGroup107(){
 const enabled=pairedWafSignature107,groups=[],profiles=[['asm','ltm']];
 const form=ve107Form('asm','Signature settings');
 if(enabled&&form===wafSignature107){
  try{
   const {change,undo,scope}=form;
   check(ve107Proposal(form.rows)===form&&ve107Command(change)===form);
   const rows=compileProposal(change);
   const {changes,holds}=prepare(form.rows,new Map(profiles[0].map(name=>[name,'nominal'])));
   check(holds.length===0&&changes.length===1&&changes[0].command===null&&changes[0].preview===form.preview&&
    changes[0].rollbackPreview===undo&&same(changes[0].adapter.reviewDependencies,profiles[0])&&
    !changes[0].adapter.apply&&rows.length===1&&rows[0].id==='wafsig'&&
    same(inverseLines(rows,undo),undo.split('\n'))&&requireExtendedQualification(rows)===true);
   groups.push({family:'wafsig',tasks:[{module:'asm',task:'Signature settings'}],change,undo,scope});
  }catch{/* New receipts and a matching operation are required. */}
 }
 const verified=groups.length===1;
 return {enabled,verified,status:verified?'VERIFIED':!enabled&&!form?'DISABLED':'HOLD',
  profiles,level:'nominal',rowCount:groups.length,groups};
}
export function pairedLdapGroup107(){
 const enabled=pairedLdap107,groups=[],profiles=[['apm','ltm']];
 const form=ve107Form('apm','AAA server');
 if(enabled&&form===ldap107){
  try{
   const {change,undo,scope}=form;
   check(ve107Proposal(form.rows)===form&&ve107Command(change)===form);
   const rows=compileProposal(change);
   const {changes,holds}=prepare(form.rows,new Map(profiles[0].map(name=>[name,'nominal'])));
   check(holds.length===0&&changes.length===1&&changes[0].command===null&&changes[0].preview===form.preview&&
    changes[0].rollbackPreview===undo&&same(changes[0].adapter.reviewDependencies,profiles[0])&&
    !changes[0].adapter.apply&&rows.length===1&&rows[0].id==='ldap'&&
    same(inverseLines(rows,undo),undo.split('\n'))&&requireExtendedQualification(rows)===true);
   groups.push({family:'ldap',tasks:[{module:'apm',task:'AAA server'}],change,undo,scope});
  }catch{/* New receipts and a matching operation are required. */}
 }
 const verified=groups.length===1;
 return {enabled,verified,status:verified?'VERIFIED':!enabled&&!form?'DISABLED':'HOLD',
  profiles,level:'nominal',rowCount:groups.length,groups};
}
export function pairedWaftGroup107(){
 const enabled=pairedWaft107;
 const offered=catalog.flatMap(([module,,...tasks])=>tasks.filter(task=>ve107Form(module,task)?.family==='waft').map(task=>[module,task]));
 const groups=[];
 if(enabled===true&&same(offered,[['asm','WAF policy']])){
  try{
   const first=ve107Form(...offered[0]);
   const {change,undo,scope}=first;
   const rows=compileProposal(change),profile=['asm','ltm'];
   check(first.separate===true&&first.merge===undefined&&first.rows.length===1&&
    same(first.commands,[change])&&ve107Command(change)===first&&ve107Proposal(first.rows)===first);
   check(rows.length===1&&rows[0].family==='paired107'&&rows[0].id==='waft'&&rows[0].create===true&&
    same(identity(rows[0]),offered[0])&&same(inverseLines(rows,undo),[undo]));
   const {changes,holds,rollbackOrder}=prepare(first.rows,new Map(profile.map(id=>[id,'nominal'])));
   const [row]=changes;
   check(!holds.length&&changes.length===1&&same(identity(row),offered[0])&&row.adapter.mode==='fixed'&&
    row.adapter.extension&&!row.adapter.apply&&same(row.adapter.reviewDependencies,profile)&&
    row.command===change&&row.rollbackPreview===undo&&same(rollbackOrder,[row.key]));
   for(const held of [false,true]){
    const state='STUDIO107 waft asm,ltm '+(held?'TRANSPARENT':'ABSENT')+' COMPLETE\n';
    check(pairedState(rows,state,held)===true);
   }
   for(const conflict of [active,['ltm'],['asm'],['apm','ltm'],['gtm','ltm'],['cgnat','ltm'],['fps','ltm']]){
    check(prepare(first.rows,new Map(conflict.map(name=>[name,'nominal']))).holds.length>0);
    let rejected=false;
    try{pairedState(rows,'STUDIO107 waft '+conflict.join(',')+' ABSENT COMPLETE\n',false)}
    catch{rejected=true}
    check(rejected);
   }
   check(requireExtendedQualification(rows)===true);
   groups.push({family:'waft',tasks:[{module:'asm',task:'WAF policy'}],change,undo,scope});
  }catch{/* Missing or mismatched direct receipts cannot authorize a policy. */}
 }
 const verified=groups.length===1;
 return {enabled,verified,status:verified?'VERIFIED':enabled===false&&!offered.length?'DISABLED':'HOLD',
  profiles:[['asm','ltm']],level:'nominal',rowCount:groups.length,groups};
}

// This is the single UDP wizard command on an already existing isolated
// VLAN. The six-command DNS service cannot qualify this different plan.
export function pairedUdpGroup107(){
 const enabled=pairedUdp107;
 const offered=catalog.flatMap(([module,,...tasks])=>tasks.filter(task=>ve107Form(module,task)?.family==='udp').map(task=>[module,task]));
 const groups=[];
 if(enabled===true&&same(offered,[['gtm','DNS listener']])){
  try{
   const form=ve107Form('gtm','DNS listener');
   const {change,undo,scope}=form;
   const rows=compileProposal(change);
   check(same(rows,[udpRow107])&&same(inverseLines(rows,undo),[undo]));
   check(form.separate===true&&form.merge===undefined&&same(form.commands,[change])&&
    ve107Command(change)===form&&ve107Proposal(form.rows)===form&&
    same(form.rows,[{ve107:true,module:'gtm',task:'DNS listener',object:udpRow107.object,
     value:udpRow107.value,address:udpRow107.address}]));
   const provisioned=new Map([['gtm','nominal'],['ltm','nominal']]);
   check(prepare(form.rows,provisioned).holds.length>0);
   provisioned.set('lc','none');
   const {changes,holds,rollbackOrder}=prepare(form.rows,provisioned);
   const [row]=changes;
   check(!holds.length&&changes.length===1&&row.adapter.mode==='fixed'&&row.adapter.extension&&
    !row.adapter.apply&&row.command===change&&row.rollbackPreview===undo&&same(rollbackOrder,[row.key]));
   for(const held of [false,true]){
    const state='STUDIO107 udp gtm,ltm '+(held?'PRESENT':'ABSENT')+' COMPLETE\n';
    check(pairedState(rows,state,held)===true);
   }
   for(const conflict of [active,['ltm'],['gtm'],['gtm','lc','ltm'],...profiles,...carrierProfiles,...fpsProfiles]){
    const inventory=new Map(conflict.map(name=>[name,'nominal']));
    if(!inventory.has('lc'))inventory.set('lc','none');
    check(prepare(form.rows,inventory).holds.length>0);
    let rejected=false;
    try{pairedState(rows,'STUDIO107 udp '+conflict.join(',')+' ABSENT COMPLETE\n',false)}
    catch{rejected=true}
    check(rejected);
   }
   check(requireExtendedQualification(rows)===true);
   groups.push({family:'udp',tasks:[{module:'gtm',task:'DNS listener'}],change,undo,scope});
  }catch{/* Hold on any missing receipt or mismatched wizard selection. */}
 }
 const verified=groups.length===1;
 return {enabled,verified,status:verified?'VERIFIED':enabled===false&&!offered.length?'DISABLED':'HOLD',
  profiles:[['gtm','ltm']],level:'nominal',rowCount:groups.length,groups};
}
