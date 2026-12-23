// Audit stored evidence only. This module does not contact devices.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {selectCases,parseCorpus} from './ve-corpus.mjs';
import {repairs} from './ltm-repairs.mjs';
import {transactions} from './rc29-historical.mjs';

const load=name=>JSON.parse(readFileSync(new URL(name+'.json',import.meta.url),'utf8'));
const suites={
 'ltm-verdicts':true,'ltm-variants':'variants','ltm-web':'web','ltm-corrected':'repairs',
 'rc29-results':'rc29','rc29-pools':'pools','rc29-listeners':'listeners',
 'rc29-network':'network','rc29-plain':'plain','rc29-bound':'bound',
 'rc29-access':'access','rc29-apm-controls':'apm-controls','rc29-dns':'dns',
 'rc29-dns-ltm':'dns-ltm','rc29-waf':'waf','rc29-waf-dns':'waf-dns',
 've-verdicts':false,'rc29-historical':'historical'
};
const hash=r=>r.sha256??r.templateSha256;
const digest=s=>createHash('sha256').update(s).digest('hex');
const rows=[];
export {rows as historicalRows};
for(const [suite,selection] of Object.entries(suites)){
 const record=load(suite);
 const lines=record.rows.map(r=>[hash(r),r.exit,r.status,...r.codes].join(' '));
 assert.deepEqual(parseCorpus([...lines,'UNCHANGED'].join('\n'),selection),record,suite);
 const fixtures=selectCases(selection);
 for(const [i,r] of record.rows.entries()){
   assert.equal(digest(fixtures[i].text),hash(r));
   rows.push({...r,suite,text:fixtures[i].text,version:record.version,build:record.build,provisioned:record.provisioned});
 }
}
const find=(suite,module,index=0)=>rows.find(x=>x.suite===suite&&x.module===module&&x.index===index);
for(const r of load('ve-enabled')){
 assert.ok(r.unchanged&&r.version==='17.5.1.6'&&r.build==='0.0.25');
 const original=find('ve-verdicts',r.module,r.index);
 if(r.status!=='INCONCLUSIVE')assert.equal(original.sha256,r.sha256);
 rows.push({...r,suite:'ve-enabled',text:original?.text});
}
const txn=name=>{
 const r=load('rc29-'+name);
 assert.ok(r.discarded&&r.unchanged&&r.result==='OBSERVED'&&r.proposalVerified===false);
 assert.deepEqual([r.mode,r.version,r.build],['transaction-validate-only','17.5.1.6','0.0.25']);
 if(name==='afm')assert.deepEqual(r.commands,transactions.afm);
 else assert.equal(r.component,'gtm listener');
 return {suite:'rc29-'+name,module:r.component??r.module,status:'DISCARDED',index:0};
};
function workspaceControl(){
 const suite='rc29-ilx-lifecycle';
 const r=load(suite);
 assert.deepEqual([r.version,r.build,r.mode,r.partition,r.workspace,r.emptyWorkspace,r.pluginCount,
   r.dryRunSafe,r.proposalVerified],['17.5.1.6','0.0.25','attended-workspace-lifecycle','Common','qa_lx',true,0,false,false]);
 assert.deepEqual(r.observations.map(x=>[x.action,x.nodeVersion]),[
   ['create','6.9.1'],['modify','0.12.15'],['undo-modify','6.9.1'],
   ['delete',null],['undo-delete-empty','6.9.1'],['delete-and-clean-owned-archives',null]
 ]);
 const [,,undo,deleted,recreated,final]=r.observations;
 assert.ok(undo.propertiesMatch&&recreated.propertiesMatch&&deleted.archives===2);
 assert.ok(final.configurationMatch&&final.emptyCommonCheck&&final.archives===0);
 return {suite,module:'empty workspace',index:0,status:'LIVE_ONLY'};
}
const apm=['Supply bind settings and disable pool use for this single server.','Include the referenced access policy.','Associate the access policy with a profile.','Set webtop-type full.','Supply the bind value locally and disable pool use.','Set webtop-type full.',null,'Disable pool use for a single server.'];
function remedy(row){
 const {module:m,index:i,suite:s}=row;
 const same=(name,reason)=>[find(s,name),reason];
 const original=(n,reason)=>[find('ve-verdicts',m,n),reason];
 const fresh=reason=>[find('rc29-historical',m),reason];
 const [type,field]=m.split('/');
 if(s.startsWith('ltm-')){
   const link=repairs.find(x=>x.original===hash(row)&&x.id===m);
   return [rows.find(x=>x.suite==='ltm-corrected'&&hash(x)===link.corrected),link.reason];
 }
 if(s==='rc29-results')return type==='weighted'?
   same('weighted/'+field+'/1-1','Set positive connection limits on both '+field+'s.') :
   same(type+'/clientssl/disabled','Use the existing clientssl parent and disable renegotiation.');
 if(s==='rc29-pools'||s==='rc29-listeners'){
   const value=({'service-down-action':'none','rate-limit-mode':'object'})[field]??'1';
   return same(type+'/'+field+'/'+value,'Use '+value+' for '+field+'.');
 }
 if(s==='rc29-network'){
   const fixes={missingVlan:['self','Include the VLAN.'],invalidMask:['self','Use the tested self IP prefix.'],
     overlappingSelf:['self','Remove the overlapping self IP.'],missingListenerVlan:['complete','Supply the listener VLAN.'],
     missingPool:['complete','Include the pool.'],missingMonitor:['complete','Use the existing monitor.']};
   return same(...fixes[m]);
 }
 if(['rc29-plain','rc29-bound'].includes(s))return same(m.replace('/nohttp/','/http/'),'Add the HTTP profile.');
 if(s==='rc29-access')return same(m.replace('/'+field+'/','/complete/'),({
   'missing-log':'Reference the default log setting.','absent-log':'Specify the default log setting explicitly.',
   'missing-profile':'Reference the declared profile.','absent-policy':'Include the policy.','missing-http':'Attach HTTP.'
 })[field]);
 if(m==='apm')return [find('rc29-apm-controls','apm',[10,8,9,6,10,6,null,10][i]),apm[i]];
 if(m==='dns'||m==='gtm')return i===4?[txn('dns-transaction'),'Use a GTM listener transaction instead of a merge file.'] :
   [find('rc29-dns','dns',3),'Declare the referenced A pool.'];
 if(m==='dns-ltm')return [find(s,m,i===1?0:i+1),i===1?'Inherit from /Common/dns.':'Create the referenced DNS profile.'];
 if(m==='waf')return [find(s,m,i+1),i===0?'Use inactive.':'Attach websecurity.'];
 switch(m){
 case 'ltm':return fresh('Create and reference a pool.');
 case 'irules':return fresh('Define and attach the HTTP rule and profiles.');
 case 'analytics':return fresh('Separate the bare address from offbox-tcp-port.');
 case 'net':return original(0,'Use a valid VLAN tag.');
 case 'ssl':return original(0,'Use the existing clientssl parent.');
 case 'ltm-dns':return original(0,'Use the existing DNS parent.');
 case 'cm':return original(0,'Omit the nonexistent device until trusted.');
 case 'asm':return original(1,'Use inactive.');
 case 'sys-file':return original(1,'Reference an existing matching lab certificate and key.');
 case 'afm':return [txn('afm'),'Create the list in a transaction and reference it with explicit rule placement.'];
 case 'cgnat':return original(1,'Use a plain CIDR member.');
 case 'lc':return original(2,'Provide a datacenter and router addresses.');
 case 'urldb':return i===0?fresh('Disable the named download schedule.'):original(1,'Add the category display name.');
 case 'ilx':
   if(i===1)return [null,'Plugin exception quarantined. No replay.'];
   assert.ok(i===0||i===2);
   return [workspaceControl(),(i===0?'Omit the unsupported description. ':'')+'Empty workspace verified live only. File merge and dry run remain blocked.'];
 default:throw Error('Unmapped '+s+' '+m);
 }
}
export const audit=rows.filter(r=>r.status!=='ACCEPTED').map(source=>{
 const [target,reason]=remedy(source);
 assert.ok(reason);
 if(target){
   assert.ok(['ACCEPTED','DISCARDED','LIVE_ONLY'].includes(target.status));
   if(target.status==='ACCEPTED')assert.notEqual(hash(source),hash(target));
 }else assert.equal(source.module,'ilx');
 return {source,target,reason};
});
export const label=r=>r.suite+' / '+r.module+' / '+r.index;
export const markdown=()=>[
 '# Historical BIG-IP correction index',
 '',
 'Each source and control names its JSON capture in test/, module field and zero-based case index. Repeated observations remain separate. A control may use different provisioning on the same release. See [scope and recovery](RC29.md#historical-rejection-audit) before using these examples.',
 '',
 'Rejected inputs include 271 rows with accepted merge controls, eight with discarded transaction controls and four live-only workspace observations with dry runs blocked. Six warnings have clean controls. One plugin exception remains quarantined.',
 '',
 '| Source capture / case / index | Verdict | Corrected capture / case / index | Remedy |',
 '|---|---|---|---|',...audit.map(({source,target,reason})=>
 '| '+label(source)+' | '+(source.codes[0]??source.status)+' | '+(target?label(target):'BLOCKED')+' | '+reason.replaceAll('|','\\|')+' |')].join('\n')+'\n';
