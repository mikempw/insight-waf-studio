import {coverageParts} from './rc91-triple-coverage.mjs';
import reviews87 from './rc87-inputs.json' with {type:'json'};
import {cases86} from './rc86-cases.mjs';
import {mergeExamples} from '../public/merge-examples.mjs';
import {platform as matrixplatform,platformPin} from './rc40-platform.mjs';
import {apm38 as matrixapm38,apm38Pin} from './rc38-apm.mjs';
import {cross as matrixcross,crossPin} from './rc36-cross.mjs';
import {afm35 as matrixafm35,afm35Pin} from './rc35-afm.mjs';
import {asm34 as matrixasm34,asm34Pin} from './rc34-asm.mjs';
import {dns as matrixdns,dnsPin} from './rc33-dns.mjs';
import {ltm as matrixltm,ltmPin} from './rc32-ltm.mjs';
import {extended,extendedPin} from './rc30-ltm-services.mjs';
import {services,servicePin} from './rc30-modes.mjs';
// Recheck the fixed baseline corpus on an attended standalone VE. Never apply it.
import {matrix,pin,boundaries,boundaryPin} from './rc30-virtual.mjs';
import {historical} from './rc29-historical.mjs';
import {buildDns} from './rc29-dns.mjs';
import {apmControls} from './rc29-apm-controls.mjs';
import {buildAccess} from './rc29-access.mjs';
import {stages,rollback,declaration} from './rc29-asm-lab.mjs';
import {networkCases,networkDigest} from './rc29-network.mjs';
import {bound,plain,rc29Cases,rc29Digest,poolCases,poolDigest,listenerCases,listenerDigest} from './rc29-service.mjs';
import {repairCases,repairDigest} from './ltm-repairs.mjs';
import {serviceCases,serviceDigest,variantCases,variantDigest,webCases,webDigest} from './ltm-service.mjs';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {execFile,spawnSync} from 'node:child_process';

import {dnsMatrix,dnsMatrixPin} from './rc30-dns-services.mjs';
import {combined,combinedPin} from './rc30-combined-services.mjs';
import {asmMatrix,asmMatrixPin} from './rc30-asm-services.mjs';
import {boundMatrix,boundMatrixPin} from './rc30-bound-services.mjs';
import {afmMatrix,afmMatrixPin} from './rc30-afm-services.mjs';
import {firewallMatrix,firewallMatrixPin} from './rc30-firewall-services.mjs';
const retests={
 'firewall-retests':['firewall-services',[0,3,6,9,12,15,18,21]],
 'afm-retests':['afm-services',[5,12,19]],
 'bound-retests':['bound-services',[15]],
 'dns-retests':['dns-services',[0,7,14,21,28,35,51]],
 'combined-retests':['combined',[11,28]],
 'asm-retests':['asm-services',[7,14]]
};
const needsAfm=key=>key==='rc36-cross'||key==='rc35-afm'||['afm-services','afm-retests','firewall-services','firewall-retests'].includes(key);
const needsGtm=key=>key==='rc33-dns'||needsAfm(key)||Object.hasOwn(retests,key)||['dns-services','combined','bound-services','asm-services'].includes(key)||Object.hasOwn(dnsPins,key);
const dnsPins={
  "dns": "5deb45185f3836f48ccb7abbb808e53fd6a6abd9671ccd6f12d8b3294f1f7b0c",
  "dns-ltm": "2b2744219ae3a89deac7945de1162cec79d5e9141604bb4c27b941e16aa1686c",
  "waf": "56d2203b1e5a30ce2cccdf658d04034154f47850dbfae3a012f6acd037b7d021",
  "waf-dns": "c52b4e15b061045c53554a7114effa2d56cc0587f5aff4dbc0f18dddbb2cd54f"
};
const usesApm=selection=>selection==='rc38-apm'||selection==='access'||selection==='apm-controls';
const provisioned=key=>{
 if(/^rc88-full-apm-([0-6]|variants|followup|pairs|controls|stacks|constraints|transport|remedies|state|triples|links|contexts|listeners|explicit|selection|tiers|weights|routes|waf|guards|firewall|fwattached|fwother|filter|persistence|derived|snat|translations|novel|holdout|repairs|sites|queries|access|accessfix|accessprobe|affinity|dual|edge|private|bindings|health|probes|cadence|limits|sni|tlsstack|tlsfix|hostnames|tlsparent|tlssequence|h2|h2mode|h2router|h2extra|dnswafcustom|iroutes|iroutecustom|gateways|gatewaycustom|vsix|vsixcustom|adminflags|statuswords|httpproxy|httpmore|httpchains|httpoptions|cookiemore|cookielimits|cookieprofile|sourcemore|sourcemask|failmore|failover|methodmore|methodguard|methods|firefix|fireports|dnswaf|fastpath|fpcontrol|ceilings|aclmerge|cover[1-6])$/.test(key)||key==='rc88-cross-apm'||key==='rc82-apm'||key==='rc87-apm'||key==='rc88-predict-apm')return ['apm','ltm'];
 if(key==='rc41-mixed')return ['apm','asm','ltm'];
 if(key==='rc41-link')return ['asm','lc','ltm'];
 if(needsAfm(key))return ['afm','asm','gtm','ltm'];
 if(needsGtm(key))return ['asm','gtm','ltm'];
 return [usesApm(key)?'apm':'asm','ltm'];
};
const digest=s=>createHash('sha256').update(s).digest('hex');
const source=readFileSync(new URL('./ve-synthetic.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
if(digest(source)!=='267cf88eac92231bffd63d0a2cd9d6c587139d9051afc4a9c9a2ccc4eefe422e')throw Error('Review fixture changes first');
export const cases=Object.entries(JSON.parse(source)).flatMap(([module,items])=>items.map((body,index)=>{
 // Preserve the index of a quarantined iRules LX observation. Never send it.
 if(body===null)return null;
 const text=body+'\n';
 if(text.includes("'"))throw Error('Unexpected fixture delimiter');
 return {module,index,text,sha256:digest(text)};
})).filter(Boolean);

export function dnsFixtures(){
 return Object.keys(dnsPins).flatMap(selectCases);
}

import {coverageCases} from './rc91-triple-coverage.mjs';
import {tripleCases} from './rc91-triples.mjs';
import {stateCases} from './rc91-state-cases.mjs';
import {remedyCases} from './rc91-remedies.mjs';
import {transportCases} from './rc91-transport.mjs';
import {constraints} from './rc91-constraints.mjs';
import {filterCases} from './rc91-filter-cases.mjs';
import {persistenceCases} from './rc91-persistence-cases.mjs';
import {derivedCases} from './rc91-derived-cases.mjs';
import {snatCases} from './rc91-snat-cases.mjs';
import {translationsCases} from './rc91-translations-cases.mjs';
import {novelCases} from './rc91-novel-cases.mjs';
import {holdoutCases} from './rc91-holdout-cases.mjs';
import {repairsCases} from './rc91-repairs-cases.mjs';
import {sitesCases} from './rc91-sites-cases.mjs';
import {queriesCases} from './rc91-queries-cases.mjs';
import {accessCases} from './rc91-access-cases.mjs';
import {accessfixCases} from './rc91-accessfix-cases.mjs';
import {sniCases} from './rc91-sni-cases.mjs';
import {tlsstackCases} from './rc91-tlsstack-cases.mjs';
import {tlsfixCases} from './rc91-tlsfix-cases.mjs';
import {hostnamesCases} from './rc91-hostnames-cases.mjs';
import {tlsparentCases} from './rc91-tlsparent-cases.mjs';
import {tlssequenceCases} from './rc91-tlssequence-cases.mjs';
import {h2Cases} from './rc91-h2-cases.mjs';
import {h2modeCases} from './rc91-h2mode-cases.mjs';
import {h2routerCases} from './rc91-h2router-cases.mjs';
import {h2extraCases} from './rc91-h2extra-cases.mjs';
import {dnswafcustomCases} from './rc91-dnswafcustom-cases.mjs';
import {iroutesCases} from './rc91-iroutes-cases.mjs';
import {iroutecustomCases} from './rc91-iroutecustom-cases.mjs';
import {gatewaysCases} from './rc91-gateways-cases.mjs';
import {gatewaycustomCases} from './rc91-gatewaycustom-cases.mjs';
import {vsixCases} from './rc91-vsix-cases.mjs';
import {fireportsCases} from './rc91-fireports-cases.mjs';
import {firefixCases} from './rc91-firefix-cases.mjs';
import {methodsCases} from './rc91-methods-cases.mjs';
import {methodguardCases} from './rc91-methodguard-cases.mjs';
import {methodmoreCases} from './rc91-methodmore-cases.mjs';
import {failoverCases} from './rc91-failover-cases.mjs';
import {failmoreCases} from './rc91-failmore-cases.mjs';
import {sourcemaskCases} from './rc91-sourcemask-cases.mjs';
import {sourcemoreCases} from './rc91-sourcemore-cases.mjs';
import {cookieprofileCases} from './rc91-cookieprofile-cases.mjs';
import {cookielimitsCases} from './rc91-cookielimits-cases.mjs';
import {cookiemoreCases} from './rc91-cookiemore-cases.mjs';
import {httpoptionsCases} from './rc91-httpoptions-cases.mjs';
import {httpchainsCases} from './rc91-httpchains-cases.mjs';
import {httpmoreCases} from './rc91-httpmore-cases.mjs';
import {httpproxyCases} from './rc91-httpproxy-cases.mjs';
import {statuswordsCases} from './rc91-statuswords-cases.mjs';
import {adminflagsCases} from './rc91-adminflags-cases.mjs';
import {vsixcustomCases} from './rc91-vsixcustom-cases.mjs';
import {dnswafCases} from './rc91-dnswaf-cases.mjs';
import {fastpathCases} from './rc91-fastpath-cases.mjs';
import {fpcontrolCases} from './rc91-fpcontrol-cases.mjs';
import {ceilingsCases} from './rc91-ceilings-cases.mjs';
import {limitsCases} from './rc91-limits-cases.mjs';
import {cadenceCases} from './rc91-cadence-cases.mjs';
import {probesCases,timingWarningCandidate} from './rc91-probes-cases.mjs';
import {healthCases} from './rc91-health-cases.mjs';
import {bindingsCases} from './rc91-bindings-cases.mjs';
import {privateCases} from './rc91-private-cases.mjs';
import {edgeCases} from './rc91-edge-cases.mjs';
import {dualCases} from './rc91-dual-cases.mjs';
import {affinityCases} from './rc91-affinity-cases.mjs';
import {accessprobeCases} from './rc91-accessprobe-cases.mjs';
import {aclmergeCases} from './rc91-aclmerge-cases.mjs';
import {firewallCases} from './rc91-firewall-cases.mjs';
import {guardsCases} from './rc91-guards-cases.mjs';
import {wafCases} from './rc91-waf-cases.mjs';
import {routingCases} from './rc91-routing-cases.mjs';
import {weightCases} from './rc91-weight-cases.mjs';
import {priorityCases} from './rc91-priority-cases.mjs';
import {selectionCases} from './rc91-selection.mjs';
import {explicitCases} from './rc91-explicit.mjs';
import {listenerCases as httpAttachments} from './rc91-listeners.mjs';
import {contextCases} from './rc91-contexts.mjs';
import {linkCases} from './rc91-links.mjs';
import {stacks} from './rc91-stacks.mjs';
import {combinations} from './rc91-combinations.mjs';
const fullKey=key=>typeof key==='string'&&/^rc88-full-(asm|apm)-([0-6]|variants|followup|pairs|controls|stacks|constraints|transport|remedies|state|triples|links|contexts|listeners|explicit|selection|tiers|weights|routes|waf|guards|firewall|fwattached|fwother|filter|persistence|derived|snat|translations|novel|holdout|repairs|sites|queries|access|accessfix|accessprobe|affinity|dual|edge|private|bindings|health|probes|cadence|limits|sni|tlsstack|tlsfix|hostnames|tlsparent|tlssequence|h2|h2mode|h2router|h2extra|dnswafcustom|iroutes|iroutecustom|gateways|gatewaycustom|vsix|vsixcustom|adminflags|statuswords|httpproxy|httpmore|httpchains|httpoptions|cookiemore|cookielimits|cookieprofile|sourcemore|sourcemask|failmore|failover|methodmore|methodguard|methods|firefix|fireports|dnswaf|fastpath|fpcontrol|ceilings|aclmerge|cover[1-6])$/.test(key);
let complete;
export async function prepareFull(){
 if(complete)return;
 const {refresh}=await import('./rc30-coverage.mjs');
 const {DatabaseSync}=await import('node:sqlite');
 const db=new DatabaseSync(':memory:'),map=new Map();
 try{
  await refresh(db,null,(id,text)=>{
   if(!/^vcmp /m.test(text))map.set(id.split('/')[3],text);
  });
 }finally{db.close()}
 if(map.size!==1353||digest(JSON.stringify([...map]))!=='9c8763850ca29c51f4d28f6d8aea69d87600b6c52fdb64b708da42cd90745c58')
  throw Error('Unreviewed full scope');
 complete=Object.freeze([...map].map(([sha256,text],index)=>{
  if(digest(text)!==sha256||/['\r\0]|\bvcmp\b/i.test(text))throw Error('Unsupported fixture');
  return Object.freeze({text,sha256,index,module:'full/'+index});
 }));
}

// Fixed object renames for predictions on inputs outside the exact archive.
// Do not expose a caller-supplied declaration, prefix or fixture selector.
const variantIndices=[0,4,5,9,13,53,77,101,187,191,209,253,267,268,269,288,296,297,298,299,300,319,320,354,355,357,358,362,368,384,452,455,509,521,522,523,524,540,541,542,550,552,553,562,565,566,569,571,572,579,580,582,586,589,601,604,605,609,610,611,657,665,693,696,697,706,713,730,774,776,787,796,800,804,805,806,832,895,923,924,925,1032,1036,1044,1048,1049,1053,1054,1055,1057,1063,1069,1087,1103,1104,1109,1115,1116,1117,1123];
const corrections=[203,265,295,353,367,383,622,624,549,561,564,773,775,585,695,779,731,739,603,543,709,781,790,801,922,1029,1,3];
function variants(followup){
 const inputs=followup?[...variantIndices,...corrections]:variantIndices;
 const rows=inputs.map((index,i)=>{
  const prefix=followup&&i<variantIndices.length?'shopwest':'vx';
  const text=complete[index].text.replaceAll('/Common/qa_','/Common/'+prefix+'_');
  if(text===complete[index].text||/['\r\0@]|password|credential|ldap|secret/i.test(text))throw Error('Unexpected variant');
  return Object.freeze({index,text,sha256:digest(text),module:(followup?'followup/':'variant/')+index});
 });
 const pin=followup?'dfab635fa17915f7a2f3990e0023b7039a173a27b7170e918557da73c27914fd':
  '4232231ad3707cea8479219a7c0d5e3745b7da17f9e17d6767f7bfed9692993e';
 if(digest(JSON.stringify(rows))!==pin)
  throw Error('Variant fixture mismatch');
 return rows;
}

import {firewallRepeat} from './rc91-firewall-repeat.mjs';
export function selectCases(ltm){
 if(fullKey(ltm)){
  if(!complete)throw Error('Missing full scope');
  if(/-(fwattached|fwother)$/.test(ltm))return firewallRepeat(ltm,selectCases);
  const batch=coverageParts.indexOf(ltm.split('-').at(-1));
  if(batch>=0)return coverageCases(complete).slice(batch*254,(batch+1)*254)
    .map((row,index)=>Object.freeze({...row,index}));
  if(ltm.endsWith('-triples'))return tripleCases(complete);
  if(ltm.endsWith('-state'))return stateCases(complete);
  if(ltm.endsWith('-remedies'))return remedyCases(complete);
  if(ltm.endsWith('-transport'))return transportCases(complete);
  if(ltm.endsWith('-constraints'))return constraints(complete);
  if(ltm.endsWith('-filter'))return filterCases();
  if(ltm.endsWith('-persistence'))return persistenceCases();
  if(ltm.endsWith('-derived'))return derivedCases();
  if(ltm.endsWith('-snat'))return snatCases();
  if(ltm.endsWith('-translations'))return translationsCases();
  if(ltm.endsWith('-novel'))return novelCases();
  if(ltm.endsWith('-holdout'))return holdoutCases();
  if(ltm.endsWith('-repairs'))return repairsCases();
  if(ltm.endsWith('-sites'))return sitesCases();
  if(ltm.endsWith('-queries'))return queriesCases();
  if(ltm.endsWith('-access'))return accessCases();
  if(ltm.endsWith('-accessfix'))return accessfixCases();
  if(ltm.endsWith('-sni'))return sniCases();
  if(ltm.endsWith('-tlsstack'))return tlsstackCases();
  if(ltm.endsWith('-tlsfix'))return tlsfixCases();
  if(ltm.endsWith('-hostnames'))return hostnamesCases();
  if(ltm.endsWith('-tlsparent'))return tlsparentCases();
  if(ltm.endsWith('-tlssequence'))return tlssequenceCases();
  if(ltm.endsWith('-h2'))return h2Cases();
  if(ltm.endsWith('-h2mode'))return h2modeCases();
  if(ltm.endsWith('-h2router'))return h2routerCases();
  if(ltm.endsWith('-h2extra'))return h2extraCases();
  if(ltm.endsWith('-dnswafcustom'))return dnswafcustomCases();
  if(ltm.endsWith('-iroutes'))return iroutesCases();
  if(ltm.endsWith('-iroutecustom'))return iroutecustomCases();
  if(ltm.endsWith('-gateways'))return gatewaysCases();
  if(ltm.endsWith('-gatewaycustom'))return gatewaycustomCases();
  if(ltm.endsWith('-vsix'))return vsixCases();
  if(ltm.endsWith('-fireports'))return fireportsCases();
  if(ltm.endsWith('-firefix'))return firefixCases();
  if(ltm.endsWith('-methods'))return methodsCases();
  if(ltm.endsWith('-methodguard'))return methodguardCases();
  if(ltm.endsWith('-methodmore'))return methodmoreCases();
  if(ltm.endsWith('-failover'))return failoverCases();
  if(ltm.endsWith('-failmore'))return failmoreCases();
  if(ltm.endsWith('-sourcemask'))return sourcemaskCases();
  if(ltm.endsWith('-sourcemore'))return sourcemoreCases();
  if(ltm.endsWith('-cookieprofile'))return cookieprofileCases();
  if(ltm.endsWith('-cookielimits'))return cookielimitsCases();
  if(ltm.endsWith('-cookiemore'))return cookiemoreCases();
  if(ltm.endsWith('-httpoptions'))return httpoptionsCases();
  if(ltm.endsWith('-httpchains'))return httpchainsCases();
  if(ltm.endsWith('-httpmore'))return httpmoreCases();
  if(ltm.endsWith('-httpproxy'))return httpproxyCases();
  if(ltm.endsWith('-statuswords'))return statuswordsCases();
  if(ltm.endsWith('-adminflags'))return adminflagsCases();
  if(ltm.endsWith('-vsixcustom'))return vsixcustomCases();
  if(ltm.endsWith('-dnswaf'))return dnswafCases();
  if(ltm.endsWith('-fastpath'))return fastpathCases();
  if(ltm.endsWith('-fpcontrol'))return fpcontrolCases();
  if(ltm.endsWith('-ceilings'))return ceilingsCases();
  if(ltm.endsWith('-limits'))return limitsCases();
  if(ltm.endsWith('-cadence'))return cadenceCases();
  if(ltm.endsWith('-probes'))return probesCases();
  if(ltm.endsWith('-health'))return healthCases();
  if(ltm.endsWith('-bindings'))return bindingsCases();
  if(ltm.endsWith('-private'))return privateCases();
  if(ltm.endsWith('-edge'))return edgeCases();
  if(ltm.endsWith('-dual'))return dualCases();
  if(ltm.endsWith('-affinity'))return affinityCases();
  if(ltm.endsWith('-accessprobe'))return accessprobeCases();
  if(ltm.endsWith('-aclmerge'))return aclmergeCases();
  if(ltm.endsWith('-firewall'))return firewallCases();
  if(ltm.endsWith('-guards'))return guardsCases();
  if(ltm.endsWith('-waf'))return wafCases();
  if(ltm.endsWith('-routes'))return routingCases();
  if(ltm.endsWith('-weights'))return weightCases();
  if(ltm.endsWith('-tiers'))return priorityCases();
  if(ltm.endsWith('-selection'))return selectionCases();
  if(ltm.endsWith('-explicit'))return explicitCases(complete);
  if(ltm.endsWith('-listeners'))return httpAttachments(complete);
  if(ltm.endsWith('-contexts'))return contextCases(complete);
  if(ltm.endsWith('-links'))return linkCases(complete);
  if(ltm.endsWith('-stacks'))return stacks(complete);
  if(ltm.endsWith('-pairs')||ltm.endsWith('-controls'))return combinations(complete,ltm.split('-').at(-1));
  if(ltm.endsWith('-variants')||ltm.endsWith('-followup'))return variants(ltm.endsWith('-followup'));
  const start=Number(ltm.at(-1))*194;
  return complete.slice(start,start+194);
 }
 if(ltm==='rc88-cross-asm'||ltm==='rc88-cross-apm'){
  const rows=['rc86-asm','rc88-ve','rc88-predict-asm'].flatMap(k=>selectCases(k));
  if(digest(JSON.stringify(rows))!=='5a936eaba5fa1ff1ecf4be39610f2401f019ccb2f83c7586a10c9c06b2a2ee0e'||
     rows.some(r=>digest(r.text)!==r.sha256||/['\r\0]|\bvcmp\b/i.test(r.text)))throw Error('Cross-profile fixture mismatch');
  return rows;
 }
 if(ltm==='rc88-predict-asm'||ltm==='rc88-predict-apm'){
  const bad=selectCases(true),fixed=selectCases('repairs');
  // Two rejected configurations share the same corrected HTTPS declaration.
  const rows=[bad[15],fixed[1],bad[16],fixed[0],bad[64],bad[74],fixed[16],bad[84],fixed[19],bad[87],fixed[20]];
  if(digest(JSON.stringify(rows))!=='0d23ed001353bc04d4e8dab3c1b9f52ea1cc5662ee5c10ecb640e45f80d00f0e')
   throw Error('Review RC88 LTM predictions');
  return rows;
 }
 if(ltm==='rc88-ve'){
  const rows=selectCases('rc87-asm').filter(r=>!r.text.startsWith('vcmp '));
  if(digest(JSON.stringify(rows))!=='d31073742c4ae18424b5f99aa7faea9316160449771e04d0ef69b1c4a62b8bb0')
   throw Error('Review RC88 VE inputs');
  return rows;
 }
 if(ltm==='rc87-asm'||ltm==='rc87-apm'){
  if(digest(JSON.stringify(reviews87))!=='71f13526e9f683d494ab0e4a71dc213293b1f99a0d02ffb33cdeaa034b8751cc')
   throw Error('Review RC87 held declarations');
  return reviews87.filter(r=>ltm==='rc87-asm'||r.text.startsWith('apm ')).map(({text,sha256,sources},index)=>{
   if(digest(text)!==sha256||/['\r\0]/.test(text))throw Error('Unrecognized declaration');
   const match=sources.some(s=>s.modules===provisioned(ltm).join(','));
   // This stable label is the input family, not the profile-specific
   // source reference. rc87-reviews resolves those by digest and modules.
   return {module:(match?'matching87/':'context87/')+sources[0].source,index,text,sha256};
  });
 }
 if(ltm==='rc86-asm'){
  const rows=cases86();
  if(digest(JSON.stringify(rows))!=='00432cb6da8f1456f3e511e081f7bba3337bea4991509a7ac43e7fee3a462d91')
    throw Error('Review RC86 ASM/LTM inputs');
  return rows;
 }
 if(ltm==='rc82-asm'||ltm==='rc82-apm'){
  if(digest(JSON.stringify(mergeExamples))!=='374d446b815dcd99b3c6a132e394689d5601a10f093e32e66fe230b939a71d38')throw Error('Review RC82 inputs');
  return mergeExamples.filter(r=>r.modules===provisioned(ltm).join(',')).map(({text,sha256,tasks},index)=>{
   if(text.includes("'")||digest(text)!==sha256)throw Error('Invalid fixed declaration');
   return {module:tasks[0],index,text,sha256};
  });
 }
 if(!ltm)return cases;
 if(ltm==='rc41-primary'||ltm==='rc41-mixed'||ltm==='rc41-link'){
   const link=ltm==='rc41-link',mixed=ltm==='rc41-mixed';
   const rows=link?cases.filter(c=>c.module==='lc'&&c.index===2):
     selectCases('apm-controls').filter(c=>(mixed?[6,8,9,10]:[8,9,10]).includes(c.index));
   const expected=link?'a70fa31c2dcf192b0299bdaee9a36972f4ff1ce4511efd318134e707bd4165c3':
     mixed?'2460745efacc3f0dcf9a17190f88751ba7f9db38ad098bad852507becd65fc11':
     'e55ad8be01af2c4b7fab8f9a99674e9e66f7677a1173079e7161c2dc9da2e10a';
   if(digest(JSON.stringify(rows))!==expected)throw Error('Review RC41 remedy inputs');
   return rows;
 }
 if(ltm==='rc40-platform'){
   if(platformPin!=='59ffa9e811387c98222a8b06ae4d47f2492f3e0a6b687a7e7c4bfab2a00519a6')throw Error('Review rc40-platform fixtures');
   return matrixplatform;
 }
 if(ltm==='rc38-apm'){
   if(apm38Pin!=='9e9222060f93ced802875d9378d5e5531e23eb838616e1386e0f165fecdc9822')throw Error('Review rc38-apm fixtures');
   return matrixapm38;
 }
 if(ltm==='rc36-cross'){
   if(crossPin!=='ecdc093a112f018897fb1bba7c2f8f8d4183d181ea8d9991f09b322010a54d51')throw Error('Review rc36-cross fixtures');
   return matrixcross;
 }
 if(ltm==='rc35-afm'){
   if(afm35Pin!=='8e0e0be1381d4640d4d2669042d251c6955384e26a0c5d6f30c3e49a34416839')throw Error('Review rc35-afm fixtures');
   return matrixafm35;
 }
 if(ltm==='rc34-asm'){
   if(asm34Pin!=='815f6ade3e9164c03be2e583fb22943b88d549424b34507feda04d9910f651a5')throw Error('Review rc34-asm fixtures');
   return matrixasm34;
 }
 if(ltm==='rc33-dns'){
   if(dnsPin!=='4f70feb85c1a8cf53c0dde05667080f5ff721e08c49bf3cc8affdce0044d277d')throw Error('Review rc33-dns fixtures');
   return matrixdns;
 }
 if(ltm==='rc32-ltm'){
   if(ltmPin!=='788836b1c6c2c2d9322eb5f1ebba1bd8088d2b0e2518eb23f5dbf9521a0a6efa')throw Error('Review rc32-ltm fixtures');
   return matrixltm;
 }
 if(ltm==='operational'){
   const matrix=[
     ...selectCases(true).filter(r=>/^monitor\/https-(0-16|5-0|5-16)$|^pool\/min-active-[23]$/.test(r.module)),
     ...selectCases('pools').filter(r=>r.module.startsWith('pool/min-active-members/')&&Number(r.module.split('/').pop())>=2&&Number(r.module.split('/').pop())<=4294967295),
     ...selectCases('listeners').filter(r=>r.module.includes('-mask/')&&Number(r.module.split('/').pop())>=32&&Number(r.module.split('/').pop())<=4294967295)
   ];
   if(matrix.length!==34)throw Error('Review operational controls');
   return matrix;
 }
 if(Object.hasOwn(retests,ltm)){
   const [scope,indices]=retests[ltm];
   const rows=selectCases(scope);
   return indices.map(i=>rows[i]);
 }
 if(ltm==='bound-services'){
   if(boundMatrixPin!=='3e7253c1826fcbdb9289b97a02dff2efbe4bbf8294f0db5c0f92d283d98eb769')throw Error('Review bound services');
   return boundMatrix;
 }
 if(ltm==='afm-services'){
   if(afmMatrixPin!=='7548f3232f20b82ca67287f3c95ae7ad102d3e10cef529a14e38d3f4a708ddae')throw Error('Review afm services');
   return afmMatrix;
 }
 if(ltm==='firewall-services'){
   if(firewallMatrixPin!=='5fbb07c3094042a40a0b30951ae90e1695fd024b65006a1e11ec2517382f7ab5')throw Error('Review firewall services');
   return firewallMatrix;
 }
 if(ltm==='asm-services'){
   if(asmMatrixPin!=='f90a921373f46ff3d64a934a1920ee9f26b6244258c31bbc4cfe132e1a087a62')throw Error('Review ASM services');
   return asmMatrix;
 }
 if(ltm==='dns-services'){
   if(dnsMatrixPin!=='16c7c1859f06cc205d55ffe4b53eee6c3e76b9f8b404764cf4e0bd8f3c3a9997')throw Error('Review DNS services');
   return dnsMatrix;
 }
 if(ltm==='combined'){
   if(combinedPin!=='9b22cd8bb98a129e41c80cbb9d0126c7ed8c0ddc24e85e529b1f2c86af8d28b8')throw Error('Review combined services');
   return combined;
 }
 if(ltm==='virtual-ltm'){
   if(extendedPin!=='5bd42d83eed880fb87cbd1d76d535fb7a1f09c47c2defd921f02f43e1173eebe')throw Error('Review extended LTM fixtures');
   return extended;
 }
 if(ltm==='virtual-fixes'){
   const fixes=services.filter(r=>r.module.includes('/http/source_addr/')||r.module.includes('/fasthttp/none/'));
   if(digest(JSON.stringify(fixes))!=='466ed77ef27954a776f3c1ec92a7b1154cfafc48d35c15852b862006b5b3f641')throw Error('Review FastHTTP corrections');
   return fixes;
 }
 if(ltm==='virtual-modes'){
   if(servicePin!=='b82ead1c67d40fccd031e375a8eff393f498e258cc8ca0501db2a1b3fec8143a')throw Error('Review service modes');
   return services;
 }
 if(ltm==='virtual-options'){
   if(boundaryPin!=='9569f355f99f9fc04425e920bb62082256f41a9d1b9e9e93c833a1e3f7fbd66b')throw Error('Review HTTPS controls');
   return boundaries;
 }
 if(ltm==='virtual-https'){
   if(pin!=='4b5ddd51c7c77b28b70acd9e7f9b9ac92e37e9509c5b60e4ceb594ee787858aa')throw Error('Review HTTPS matrix');
   return matrix;
 }
 if(ltm==='historical'){
   const rows=historical(digest);
   if(digest(JSON.stringify(rows))!=='4f8abf621f98543ac5e61b350c34b05fdfd60af45730fc967a8fca1473e98357')throw Error('Review historical repairs');
   return rows;
 }
 if(Object.hasOwn(dnsPins,ltm)){
   const {rows,pin}=buildDns(cases,digest)[ltm];
   if(pin!==dnsPins[ltm])throw Error('Review DNS and ASM inputs');
   return rows;
 }
 if(ltm==='apm-controls'){
   const controls=apmControls(cases,digest);
   if(digest(JSON.stringify(controls))!=='6e88f624024866ede012436ce69e8c9b84f692ec8431a59fdc1deaef609f63c3')throw Error('Review APM controls');
   return controls;
 }
 if(ltm==='asm-lab'){
   if(digest(JSON.stringify([stages,rollback,declaration]))!=='31d4c8538ac14f7881cb46aec4a39ff37d4fec460e7ce8b70bbc22c9fad63ec7')throw Error('Review fixture');
   return [declaration.replace(' /Common/websecurity { context all }',''),declaration]
     .map((text,index)=>({text,module:'asm-lab',index,sha256:digest(text)}));
 }
 if(ltm==='access'){
   const access=buildAccess(repairCases,digest);
   if(access.digest!=='704109c128daa3532da3a5fc651151f9189ebefaa7ccbb0ba3da5505cc401329')throw Error('Review access cases first');
   return access.cases;
 }
 if(ltm==='bound'){
   if(bound.digest!=='36665e5b1b0df9eb4254d42b5141158e531d26e6dc1a1e56445b8679ac9c5d88')throw Error('Review bound cases first');
   return bound.cases;
 }
 if(ltm==='plain'){
   if(plain.digest!=='f8f41363788d6efe910401195c20b4f40c0d529a2b16d4b7a5c2e1f52018c8d5')throw Error('Review plain cases first');
   return plain.cases;
 }
 if(ltm==='listeners'){
   if(listenerDigest!=='024d0df422c7e3cd968966fcff894cc3d35b2c06f7219dc3cb5e1572eb15d3c1')throw Error('Review listener cases first');
   return listenerCases;
 }
 if(ltm==='pools'){
   if(poolDigest!=='5b85bbe97764035847cc72ce37e96036c792d15fbce47a0209878e5c45a74577')throw Error('Review pool cases first');
   return poolCases;
 }
 if(ltm==='network'){
   if(networkDigest!=='b2822324195682d0651f04d6925215117555a74295085191fed4b7a5ca762eff')throw Error('Review network cases first');
   return networkCases;
 }
 if(ltm==='rc29'){
   if(rc29Digest!=='ed865e028950d80510e86aaa0fb6ae7bde9a6d1767730d3d667ba160051b5c75')throw Error('Review RC.29 fixture changes first');
   return rc29Cases;
 }
 if(ltm==='repairs'){
   if(repairDigest!=='0ede4843a1e69af0d9adc2ce4eed0c9ce4ffbfaf7c06413edcf8ed5f254354e2')throw Error('Review LTM corrections first');
   return repairCases;
 }
 if(ltm==='monitors'){
   const subset=['monitor/https-5-5','monitor/https-5-4','node-monitor/tcp','node-monitor/http','node-monitor/https'];
   return [...selectCases(true),...selectCases('variants')].filter(c=>subset.includes(c.module));
 }
 if(ltm==='web'){
   if(webDigest!=='10a2052926b247951245e108b4c04b6641b2d45b25cf6719fcc6756fd8671c40')throw Error('Review web fixture changes first');
   return webCases;
 }
 if(ltm==='variants'){
   if(variantDigest!=='fd8cc14185fe4d1f50ed842e034d68058b5caa91c381b529f4b9c4e4d69d1b1a')throw Error('Review variant changes first');
   return variantCases;
 }
 if(ltm!==true)throw Error('Unknown fixture selection');
 if(serviceDigest!=='1730576181d576ee3d8572d018204dbe155dc2ba00e5e9fc1ad16dd5fb74e846')throw Error('Review LTM fixture changes first');
 return serviceCases;
}

export function parseCorpus(transcript,ltm=false){
 return parseSelection(transcript,ltm,selectCases(ltm));
}
function parseSelection(transcript,ltm,cases){
 const lines=transcript.trimEnd().split('\n');
 if(lines.length!==cases.length+1||lines.pop()!=='UNCHANGED')throw Error('Incomplete capture');
 const rows=cases.map(({sha256,module,index,text},i)=>{
   const match=/^([a-f0-9]{64}) (0 (?:ACCEPTED|MONITOR_WARNING|APM_LOG_WARNING)|1 (?:INPUT_REJECTED|SYNTAX_REJECTED|MCPD_REJECTED [a-f0-9]{8})|[0-9]{1,3} INCONCLUSIVE)$/.exec(lines[i]);
   if(!match||match[1]!==sha256)throw Error('Invalid observation');
   const [rc,status,id]=match[2].split(' ');
   if(status==='MONITOR_WARNING'&&fullKey(ltm)&&
     (ltm.endsWith('-cadence')?index%22!==17:ltm.endsWith('-probes')?!timingWarningCandidate(index):(ltm.endsWith('-variants')||ltm.endsWith('-followup'))?index!==550:![44,45].some(n=>selectCases(true)[n].sha256===sha256)))throw Error('Unexpected monitor warning');
   if(Number(rc)>255)throw Error('Invalid exit');
   if(status==='APM_LOG_WARNING'&&fullKey(ltm)&&
     !(ltm.endsWith('-accessprobe')&&/^accessprobe\/(access|hook|waf)-probe-no-log$/.test(module))&&
     !selectCases('access').some(r=>r.sha256===sha256&&r.module.startsWith('apm/absent-log/')))throw Error('Unexpected access warning');
   if(status==='APM_LOG_WARNING'&&!fullKey(ltm)&&(ltm!=='access'||!module.startsWith('apm/absent-log/')))throw Error('Unexpected APM warning');
   const hash=text.includes('@EPHEMERAL@')?{templateSha256:sha256}:{sha256};
   return {module,index,...hash,exit:Number(rc),status,codes:id?[id]:[]};
 });
 return {result:'OBSERVED',proposalVerified:false,unchanged:true,version:'17.5.1.6',build:'0.0.25',
   mode:'verify-merge',provisioned:provisioned(ltm),rows};
}

export function recheck(args,ltm=false,binding){
 return runCorpus(args,ltm,binding);
}
// Resolve positions against the fixed fixture generator. Never accept file
// contents from the controller, even for the validation-only operation.
export function recheckHeld(args,ltm,binding,positions){
 if(!fullKey(ltm)||!Array.isArray(positions)||positions.length<1||positions.length>127||
    positions.some(i=>!Number.isSafeInteger(i)||i<0))throw Error('Unexpected held positions');
 return runCorpus(args,ltm,binding,positions);
}
function runCorpus(args,ltm,binding,positions){
 const predict=fullKey(ltm)||ltm==='rc88-cross-asm'||ltm==='rc88-cross-apm'||ltm==='rc88-predict-asm'||ltm==='rc88-predict-apm';
 if(predict&&!binding)throw Error('Missing prediction binding');
 if(binding!==undefined&&(!predict&&!['rc86-asm','rc88-ve','rc87-apm'].includes(ltm)||
  binding.modules!==provisioned(ltm).join(',')||args.at(-1)!=='root@'+binding.host||
  !/^17\.5\.1\.6 0\.0\.25 nominal Standalone( [0-9a-f]{64}){3}$/.test(binding.snapshot)))throw Error('Invalid binding');
 const group=selectCases(ltm);
 const cases=positions?positions.map(i=>group[i]):group;
 if(positions&&cases.some(c=>!c||digest(c.text)!==c.sha256||/['\r\0]/.test(c.text)))throw Error('Unexpected held fixture');
 const probe=readFileSync(new URL('../offline/src/probe.sh',import.meta.url),'utf8').replaceAll('\r\n','\n');
 const input=probe.replace("export LC_ALL=C","")+`
before=$(snapshot) || exit 71
${binding?"[[ $before == '"+binding.snapshot+"' ]] || exit 88":''}
[[ "$before" == '17.5.1.6 0.0.25 nominal Standalone '* ]] || exit 72
levels=$(tmsh -q list sys provision level | awk '$1=="sys" && $2=="provision"{k=$3} $1=="level" && $2!="none"{print k,$2}' | sort) || exit 73
[[ "$levels" == $'${provisioned(ltm).map(name=>name+' nominal').join('\\n')}' ]] || exit 74
${needsGtm(ltm)?`tmsh -q show sys failover | grep -q '^Failover active' || exit 84
tmsh -q show sys provision | awk '$1=="gtm" && $2+$3+$4+$5>0 {ok=1} END{exit !ok}' || exit 85
bigstart status gtmd | grep -q '^gtmd .*run (pid ' || exit 86`:''}
${needsAfm(ltm)?`tmsh -q show sys provision | awk '$1=="afm" && $2+$3+$4+$5>0 {ok=1} END{exit !ok}' || exit 87`:''}
check_case() {
 local rc msg result ids
 f=$(mktemp /var/tmp/studio.XXXXXXXX) || exit 75
 trap 'rm -f -- "$f"' EXIT
 printf %s "$2" > "$f" || exit 76
 [[ "$(digest < "$f")" == "$1" ]] || exit 77
 if [[ "$2" == *'@EPHEMERAL@'* ]]; then
   local synthetic
   synthetic=$(openssl rand -hex 24) || exit 81
   [[ "$synthetic" =~ ^[a-f0-9]{48}$ ]] || exit 82
   printf %s "\${2/@EPHEMERAL@/$synthetic}" > "$f" || exit 83
   unset synthetic
 fi
 msg=$(tmsh -q load sys config verify merge file "$f" 2>&1)
 rc=$?
 rm -f -- "$f" || exit 78
 trap - EXIT
 after=$(snapshot) || exit 79
 [[ "$before" == "$after" ]] || exit 80
 result=INCONCLUSIVE
 if [[ $rc == 0 && "$msg" =~ ^[[:space:]]*Validating[[:space:]]configuration[.][.][.][[:space:]]+"$f"[[:space:]]*$ ]]; then
   result=ACCEPTED
 elif [[ $rc == 0 && "$msg" == *'There were warnings:'*'interval is larger than timeout. It is adjusted accordingly.'* ]]; then
   result=MONITOR_WARNING
 elif [[ $rc == 0 && "$msg" == "Validating configuration..."$'\\n  '"$f"$'\\nThere were warnings:\\napm log-setting (/Common/default-log-setting) is attached to apm profile access (/Common/${fullKey(ltm)&&ltm.endsWith('-accessprobe')?'path91_access':'qa_access'}). You may replace this log setting with your own setting.' ]]; then
   result=APM_LOG_WARNING
 elif [[ $rc == 1 ]]; then
   ids=$(printf '%s\\n' "$msg" | grep -Eo '^[0-9a-f]{8}:3:' | cut -d: -f1)
   if [[ "$ids" =~ ^[0-9a-f]{8}$ ]]; then result="MCPD_REJECTED $ids"
   elif [[ -z "$ids" && "$msg" == *'01070588:7:'*'can only be applied to pool members.'*'Validating configuration process failed.'* ]]; then result='MCPD_REJECTED 01070588'
   elif [[ -z "$ids" && "$msg" == *'Syntax Error'* ]]; then result=SYNTAX_REJECTED
   elif [[ -z "$ids" && "$msg" == *'Data Input Error'* ]]; then result=INPUT_REJECTED
   fi
 fi
 printf '%s %s %s\\n' "$1" "$rc" "$result"
}
`+cases.map(c=>"check_case "+c.sha256+" '"+c.text+"'").join('\n')+'\necho UNCHANGED\n';
 if(fullKey(ltm)){
  return new Promise((resolve,reject)=>{
   const child=execFile('/usr/bin/ssh',[...args,'bash -s'],{encoding:'utf8',timeout:900000,maxBuffer:65536},
    (error,stdout)=>{
     const rows=stdout.trimEnd().split('\n').filter(line=>/^[a-f0-9]{64} /.test(line));
     const count=Math.min(rows.length,cases.length);
     if(error)return reject(Error('SSH_'+(Number.isInteger(error.code)?error.code:'OTHER')+'_'+count));
     try{resolve(parseSelection(stdout,ltm,cases))}catch{
      const bad=rows.findIndex((line,i)=>!line.startsWith(cases[i]?.sha256+' ')||
       !/^[a-f0-9]{64} (0 (ACCEPTED|MONITOR_WARNING|APM_LOG_WARNING)|1 (INPUT_REJECTED|SYNTAX_REJECTED|MCPD_REJECTED [a-f0-9]{8})|[0-9]{1,3} INCONCLUSIVE)$/.test(line));
      reject(Error('PARSE_'+count+'_'+(bad<0?'ORDER':bad)));
     }
    });
   child.stdin.on('error',()=>{});child.stdin.end(input);
  });
 }
 const r=spawnSync('/usr/bin/ssh',[...args,'bash -s'],{input,encoding:'utf8',timeout:binding?900000:ltm==='virtual-https'?900000:360000,maxBuffer:32768,stdio:['pipe','pipe','inherit']});
 if(r.status!==0)throw Error('Capture failed');
 return parseCorpus(r.stdout,ltm);
}
