// An exact forward observation can explain a strict hold, never lift it.
// Keep this lookup downstream of both independent offline decisions.
import {matrixLookup} from './rc88-full-lookup.mjs';
import {modeledBaseline} from './merge-generator.mjs';

const labs=['asm,ltm','apm,ltm'];
// Only exact, already held lab proposals reach this display helper.
// Names identify candidate resource requests, never proven entitlements.
const modulePatterns=[
 ['afm',/^security firewall (?:policy|rule-list) /m],
 ['apm',/^apm /m],['asm',/^(?:asm policy|security (?:dos|log) profile) /m],
 ['avr',/^ltm profile analytics /m],['cgnat',/^ltm lsn-pool /m],
 ['fps',/^security anti-fraud profile /m],['gtm',/^gtm /m],
 ['pem',/^pem policy /m],['sslo',/^sys provision sslo /m]
];
const declined=new Set(['afm+asm+cgnat','afm+asm+pem','asm+cgnat+pem']);
function moduleObservation(change,modules){
 const names=modulePatterns.filter(([name,re])=>!modules.split(',').includes(name)&&re.test(change)).map(([name])=>name);
 if(!names.length||names.length>3)return null;
 const group=names.join('+');
 const rejected=modules==='apm,ltm'&&declined.has(group);
 return Object.freeze({group,decision:rejected?'01071008:3':'VALIDATED_DISCARDED'});
}
async function digest(text){
 const bytes=new TextEncoder().encode(text);
 // TextEncoder silently substitutes unpaired surrogates. Never claim an
 // exact match for two declarations with different text.
 if(new TextDecoder('utf-8',{ignoreBOM:true}).decode(bytes)!==text)return null;
 const hash=await crypto.subtle.digest('SHA-256',bytes);
 return Array.from(new Uint8Array(hash),b=>b.toString(16).padStart(2,'0')).join('');
}

export async function pairedHold(input){
 const {base,change,modules,version,build}=input??{};
 if(!labs.includes(modules)||base!==modeledBaseline(modules)||typeof change!=='string'||!change||
    version!=='17.5.1.6'||build!=='0.0.25'||change.includes('@EPHEMERAL@'))return null;
 const proposalSha256=await digest(change);
 if(!proposalSha256)return null;
 const profiles=[];
 for(const name of labs){
  const baselineSha256=await digest(modeledBaseline(name));
  const row=matrixLookup({proposalSha256,baselineSha256,modules:name,version,build});
  if(!row?.exact||row.template||row.native!=='ACCEPTED'||row.codes.length||
     !['PASS','REVIEW'].includes(row.strict)||row.rollback!==(row.strict==='PASS')||
     (name===modules&&row.strict!=='REVIEW')||!Number.isFinite(Date.parse(row.recordedAt))||
     (profiles.length&&profiles[0].recordedAt!==row.recordedAt))return null;
  profiles.push(Object.freeze({modules:name,strict:row.strict,findings:row.warnings,recordedAt:row.recordedAt}));
 }
 return Object.freeze({native:'ACCEPTED',provisioning:moduleObservation(change,modules),profiles:Object.freeze(profiles),eligible:false,
  rollbackVerified:false,nativeVerified:false,deploymentEnabled:false});
}
