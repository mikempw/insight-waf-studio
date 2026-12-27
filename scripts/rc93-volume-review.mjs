// Offline analysis of the frozen APM+LTM requests, never a device adapter.
// Bind the measured geometry to the recorded observations. A projection
// grants no live compatibility, rollback or quarantine release.
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {isDeepStrictEqual as same} from 'node:util';
import {verifyCopy} from '../test/rc91-maintenance.mjs';
import {verifyAppdata} from '../test/rc93-appdata.mjs';
const check=x=>{if(!x)throw Error('Application volume evidence unconfirmed')};
function load(file,digest){
 const raw=readFileSync(new URL('../test/'+file,import.meta.url),'utf8').replaceAll('\r\n','\n');
 check(createHash('sha256').update(raw).digest('hex')===digest);
 return JSON.parse(raw);
}
export function measured(){
 const copy=verifyCopy(load('rc92-ve-copy.json','ae351a9ee253889c3a712d3335444d817d887ba0b3b4fe78e9526d6e080e2ab3'));
 const current=verifyAppdata(load('rc93-ve-appdata.json','54f764aab4acd7e8da8dd8a37603907377272c51c9bcd7fdcacb9ec228736ac7'));
 check(current.started>copy.finished&&same(current.reports,copy.reports)&&same(current.profiles,copy.profiles));
 const {wholeMiB,directoryKiB}=current.volumes[1];
 check(wholeMiB===25115&&directoryKiB===26128384);
 return current;
}
export function confirmLimits(source,limits){
 verifyAppdata(source);
 const {diskLimitEvents:events}=limits;
 check(limits.moduleProfile===source.profiles[1].modules&&limits.code==='01071008:3'&&
  same(limits.fields,['utcMilliseconds','requiredMB','availableMB'])&&
  events.length===12&&source.reports[1].rows.every(row=>row[2]===limits.code));
 const required=events[0][1];
 check(Number.isSafeInteger(required)&&required>source.volumes[1].wholeMiB);
 for(const [i,row] of events.entries()){
  const [at,need,budget]=row;
  check(row.length===3&&Number.isSafeInteger(at)&&at>=source.started&&at<=source.finished&&
   (!i||at>events[i-1][0])&&need===required&&budget===source.volumes[1].wholeMiB);
 }
 return required;
}
export function volumeReview(){
 const source=measured(),{wholeMiB,directoryKiB}=source.volumes[1];
 // The exact required figure is from the matched disk diagnostics, not
 // inferred from the generic provisioning error number.
 const limits=load('rc93-ve-limits.json','221a7e3862fd9fa6cf7ecc3bce1a9b2603b7630dc1d2fd585a29626b160bc3d7');
 const requiredMB=confirmLimits(source,limits),targetKiB=32*1024*1024;
 const growthMiB=(targetKiB-directoryKiB)/1024;
 const freeMiB=40156;
 check(growthMiB>requiredMB-wholeMiB&&growthMiB<freeMiB);
 return {status:'HOLD',scope:'apm,ltm',measuredAt:source.finished,requiredMB,
  filesystemMiB:wholeMiB,shortfallMB:requiredMB-wholeMiB,
  proposed:{directory:'/appdata',targetKiB,growthMiB,remainingVgMiB:freeMiB-growthMiB,
   rebootRequired:true,inPlaceShrink:false,restorePointRequired:true},
  provisioned:false,serviceRecoveryVerified:false,rollbackVerified:false,deploymentEnabled:false};
}
if(import.meta.main)console.log(JSON.stringify(volumeReview(),null,2));
