// Standalone typed commands with measured, separately validated recovery.
// Neither object names nor inverse text are derived from device output.
import {isDeepStrictEqual as same} from 'node:util';
import {detachedInventory} from './detached107-inventory.mjs';
import {linkedInventory} from './linked107-inventory.mjs';
import {inventory as cacheInventory} from './cache107-inventory.mjs';
import {protectionRow} from './protection107.mjs';
import {udpPlanInventory} from './udp107-inventory.mjs';
import {udpRow107,udpMissing,qualifiedUdp} from './udp107-qualification.mjs';
import {request107,requestPlanInventory} from './request107-inventory.mjs';
import {requestMissing} from './request107-qualification.mjs';
import {request107Guest} from './file107-guest.mjs';
import {file107Entries} from '../public/file-scope107.mjs';
import {qualifiedFile} from './file107-qualification.mjs';
import {ruleInventory} from './rule107-inventory.mjs';
import {templateInventory} from './template107.mjs';
import {cgnat107,cgnatInventory} from './cgnat107-inventory.mjs';
import {fps107,fpsPlanInventory} from './fps107-inventory.mjs';
import {link107,linkPlanInventory,routingProfile} from './link107-inventory.mjs';
import {linkMissing,datacenterMissing} from './link107-qualification.mjs';
import {link107Guest,carrier107Guest,file107Guest,fps107Guest} from './file107-guest.mjs';
import {attachmentPlanInventory} from './attachment107-inventory.mjs';
import {attachment107,attachmentUndo,qualifiedAttachment} from './attachment107-qualification.mjs';
import {requireBatch107} from './qualification107.mjs';
import {waftRow,qualifiedWaft,waftState} from './waft107-qualification.mjs';
import {ldapRow,qualifiedLdap,ldapState} from './ldap107-qualification.mjs';
import {signatureRow,qualifiedSignature,signatureState} from './wafsig107-qualification.mjs';
import {graphRow,qualifiedGraph,graphUndo,graphState} from './wafgraph107-qualification.mjs';
const check=ok=>{if(!ok)throw Error('PAIRED_SCOPE')};
const carrier=id=>id==='lsn'||id==='napt';
function create(id,module,task,kind,name,params){
 const object='/Common/'+name,key=kind+' '+object;
 return {module,task,kind,object,key,command:'create '+key+' '+params,extension:true,create:true,family:'paired107',id};
}
// Use the immutable ID for journal and approval binding. Only the specific
// file adapter may translate it to a declaration. Never submit IDs to tmsh.
function fileChoice(entry){
 const {module,task,object}=entry.choices[0];
 if(carrier(entry.family)){
  const {key,merge,undo}=cgnat107(entry.family);
  check(entry.id==='studio-file107-'+entry.family&&entry.key===key&&entry.merge===merge&&entry.undo===undo&&
   module==='cgnat'&&object==='/Common/qa_lsn'&&task===(entry.family==='lsn'?'LSN pool':'Translation settings'));
 }else if(entry.family==='request'){
  check(entry.id==='studio-file107-request'&&entry.key===request107.object&&entry.merge===request107.create&&entry.undo===request107.remove&&
   same(entry.choices,[{file107:true,module:'apm',task:'Per-request policy',object:'/Common/qa_request',value:'per-rq-policy'}]));
 }else if(entry.family==='link'){
  check(entry.id==='studio-file107-link'&&entry.key===link107.object&&entry.merge===link107.create&&entry.undo===link107.remove&&
   same(entry.choices,[{file107:true,module:'lc',task:'Link',object:'/Common/qa_link',value:'/Common/qa_dc'}]));
 }else if(entry.family==='fps'){
  check(entry.id==='studio-file107-fps'&&entry.key===fps107.key&&entry.merge===fps107.merge&&entry.undo===fps107.undo&&
   same(entry.choices,[{file107:true,module:'fps',task:'Protection profile',object:'/Common/qa_fraud',value:'qa'}]));
 }else check(entry.family==='rule'||entry.family==='template');
 return [{module,task,object,key:entry.key,kind:entry.key.slice(0,-object.length-1),
  command:entry.id,merge:entry.merge,extension:true,create:true,family:'paired107',id:entry.family}];
}
const choices=[
 ...file107Entries.map(fileChoice),
 [waftRow],
 [graphRow],
 [ldapRow],
 [signatureRow],
 [udpRow107],
 [attachment107],
 [create('cache','ltm-dns','Cache','ltm dns cache transparent','studio_cache','description Regional')],
 [create('resolver','ltm-dns','Resolver','ltm dns cache resolver','studio_resolver','description Regional')],
 [create('app','app','Application service','sys application service','qa_app','template none')],
 [create('dos','afm','DoS profile','security dos profile','qa_dos','description qa')],
 [create('linked','apm','Access policy','apm policy access-policy','qa_access','type access-policy'),
  create('linked','apm','Access profile','apm profile access','qa_ap','access-policy /Common/qa_access log-settings add { /Common/default-log-setting }')]
];
export function pairedRows(lines){
 const batch=choices.find(rows=>same(lines,rows.map(r=>r.command)));
 return batch?structuredClone(batch):null;
}
export function pairedUndo(rows){
 if(rows?.length===1&&rows[0]?.family==='protection'){
  const row=protectionRow(rows[0].command);
  check(row&&same(rows,[row]));
 }else check(choices.some(batch=>same(rows,batch)));
 if(rows[0].id==='request')return request107.remove.split('\n');
 if(rows[0].id==='wafgraph')return graphUndo(rows);
 if(rows[0].id==='link')return link107.remove.split('\n');
 if(rows[0].id==='attach')return [attachmentUndo];
 return rows.toReversed().map(r=>'delete '+r.key+(r.id==='app'?'.app/qa_app':''));
}
export function requirePaired107(rows){
 const inverse=pairedUndo(rows);
 if(rows[0].id==='waft')return qualifiedWaft(rows,inverse);
 if(rows[0].id==='ldap')return qualifiedLdap(rows,inverse);
 if(rows[0].id==='wafsig')return qualifiedSignature(rows,inverse);
 if(rows[0].id==='wafgraph')return qualifiedGraph(rows,inverse);
 if(rows[0].id==='udp')return qualifiedUdp(rows,inverse);
 if(rows[0].id==='attach')return qualifiedAttachment(rows,inverse);
 if(rows[0].merge)return qualifiedFile(rows[0].id,rows[0].merge,inverse.join('\n'));
 return requireBatch107(rows.map(r=>r.command),inverse);
}
export function pairedState(rows,raw,held){
 pairedUndo(rows);
 if(rows[0].id==='waft')return waftState(rows,raw,held);
 if(rows[0].id==='ldap')return ldapState(rows,raw,held);
 if(rows[0].id==='wafsig')return signatureState(rows,raw,held);
 if(rows[0].id==='wafgraph')return graphState(rows,raw,held);
 const profiles=rows[0].id==='request'?['apm,ltm']:['link','udp'].includes(rows[0].id)?[routingProfile]:rows[0].id==='fps'?['fps,ltm']:carrier(rows[0].id)?['cgnat,ltm']:rows[0].merge||rows[0].id==='attach'?['asm,ltm','apm,ltm']:['apm,asm,ltm'];
 check(typeof held==='boolean'&&profiles.some(profile=>raw==='STUDIO107 '+rows[0].id+' '+profile+' '+(held?'PRESENT':'ABSENT')+' COMPLETE\n'));
 return true;
}
export function pairedShell(rows){
 pairedUndo(rows);
 check(!['waft','wafgraph','wafsig','ldap'].includes(rows[0].id)); // Never stage the policy create on the PTY.
 const {id,key}=rows[0];
 if(id==='udp')return ["paired_kind='udp'","object='"+key+"'","udp_missing='"+udpMissing+"'",udpPlanInventory()].join('\n');
 if(id==='attach')return "paired_kind='attach'\nobject='"+key+"'\n"+attachmentPlanInventory();
 if(id==='request')return ["paired_kind='request'","object='"+key+"'",
  "file107_missing='"+requestMissing[0]+"'","request_missing=("+requestMissing.map(code=>"'"+code+"'").join(' ')+")",
  requestPlanInventory(),request107Guest()].join('\n');
 if(id==='link')return ["paired_kind='link'","object='"+key+"'",
  "file107_missing='"+linkMissing+"'","file107_missing_dc='"+datacenterMissing+"'",
  linkPlanInventory(),link107Guest()].join('\n');
 if(rows[0].merge){
  const helpers=id==='fps'?fpsPlanInventory():carrier(id)?cgnatInventory(id):id==='rule'?ruleInventory():templateInventory();
  return ["paired_kind='"+id+"'","object='"+key+"'","file107_missing='REJECTED 01020036:3'",helpers,
   id==='fps'?fps107Guest():carrier(id)?carrier107Guest(id):file107Guest()].join('\n');
 }
 const script=id==='linked'?linkedInventory():['cache','resolver'].includes(id)?
  cacheInventory('empty').replace('cache_inventory()', 'empty_objects()')+'\n'+
  cacheInventory('retained-'+id).replace('cache_inventory()','retained_object()'):
  detachedInventory(id);
 return "paired_kind='"+id+"'\nobject='"+key+"'\n"+script;
}
