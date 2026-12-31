// Pure model for one lab collector. No transport, enrollment or deployment
// authorization. The trusted guest supplies settings_inventory output and
// independently measures full running, saved and untouched configuration.
import {isDeepStrictEqual as same} from 'node:util';
import {settingsRow,settingsQualify,settingsUndo,settingsReadback} from './settings-model106.mjs';

const kind='analytics global-settings';
const disabled='offbox-protocol none offbox-tcp-addresses none offbox-tcp-port 0';
const active='offbox-protocol tcp offbox-tcp-addresses { 192.0.2.18 } offbox-tcp-port 514';
const forward='modify '+kind+' '+active.replace('addresses {','addresses replace-all-with {');
const inverse='modify '+kind+' '+disabled;
const check=(ok,reason)=>{if(!ok)throw Error('TELEMETRY_'+reason)};
const digest=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s);

export function telemetryRow(command){
 return arguments.length===1&&command===forward?settingsRow(command):null;
}

// First use can leave an extra recursive stanza. Even an existing empty
// stanza is outside this model until its exact physical recovery is proven.
const projection=body=>'# studio-recursive '+kind+' NONEMPTY\n'+kind+' {\n    '+body+'\n}\n';
function levels(base){
 const tail=projection(disabled);
 check(typeof base==='string'&&base.length<=65536&&base.endsWith('\n'+tail),'PREIMAGE');
 return base.slice(0,-tail.length);
}

export function telemetryQualify(rows,base){
 const row=telemetryRow(forward);
 check(arguments.length===2&&row&&same(rows,[row]),'SINGLE_OPERATION');
 const prefix=levels(base);
 check(same(settingsQualify(rows,base),[inverse])&&settingsUndo(row,inverse,base),'INVERSE');
 const projected=prefix+projection(active);
 check(settingsReadback(row,projected,inverse),'PROJECTION');
 return [inverse];
}
export function telemetryUndo(row,undo,base){
 try{return arguments.length===3&&telemetryQualify([row],base)[0]===undo}
 catch{return false}
}
export function telemetryReadback(row,post,undo,base){
 check(arguments.length===4&&telemetryUndo(row,undo,base),'INVERSE');
 check(post===levels(base)+projection(active)&&settingsReadback(row,post,undo),'READBACK');
 return true;
}
export function telemetryRestored(row,restored,undo,base,post){
 check(arguments.length===5&&telemetryReadback(row,post,undo,base)&&restored===base,'RESTORATION');
 return true;
}

// This cross-check consumes scoped observations, never a full export.
// It cannot establish their provenance, collector delivery or service health.
export function telemetryPair(runs){
 check(arguments.length===1&&Array.isArray(runs)&&runs.length===2,'PAIR');
 const targets=new Set();
 for(const [slot,modules] of ['asm,ltm','apm,ltm'].entries()){
  const run=runs[slot];
  const {target,before,changed,restored}=run??{};
  check(digest(target)&&!targets.has(target)&&same(run,{
   target,version:'17.5.1.6',build:'0.0.25',ha:'Standalone',modules,
   command:forward,undo:inverse,before,changed,restored
  }),'TARGET');
  targets.add(target);
  const {boot,running,saved,untouched,inventory}=before??{};
  check([boot,running,saved,untouched].every(digest)&&same(before,{boot,running,saved,untouched,inventory}),'BASELINE');
  check(digest(changed?.running)&&changed.running!==running&&
   same(changed,{...before,running:changed.running,inventory:changed.inventory}),'DRIFT');
  check(same(restored,before),'RESTORATION');
  telemetryRestored(telemetryRow(forward),restored.inventory,inverse,inventory,changed.inventory);
  // settingsQualify has verified exactly two active nominal modules. Bind
  // the second one to this slot, even if both observations name different targets.
  const words=levels(inventory).trim().split(/\s+/);
  const active=[];
  for(let i=0;i<words.length;i+=7)if(words[i+5]==='nominal')active.push(words[i+2]);
  check(active.sort().join(',')===modules,'PROFILE');
 }
 return {stateMatched:true,deliveryVerified:false,rollbackVerified:false,productionApproved:false,deploymentEnabled:false};
}
