// Local-only bridge from an exported plan to the Rust review and signature verifier.
import {createHash} from 'node:crypto';
import {readFileSync,mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
import {isDeepStrictEqual} from 'node:util';
import {prepare,strategies,gitSettings,rollout} from './public/change-wizard.mjs';
const binary=fileURLToPath(new URL('./offline/bin/linux-x86_64/bigip-offline',import.meta.url));
const requireValid=(ok,message)=>{if(!ok)throw Error(message)};
const parse=bytes=>JSON.parse(new TextDecoder('utf8',{fatal:true}).decode(bytes));
function rust(args,input){
 const p=spawnSync(binary,args,{input,encoding:'utf8',maxBuffer:64*1024*1024,timeout:90000});
 requireValid([0,1,2].includes(p.status),'Rust review unavailable or input rejected.');
 return JSON.parse(p.stdout);
}
export function reconstruct(raw){
 const plan=parse(raw);
 requireValid(Buffer.from(JSON.stringify(plan,null,2)).equals(raw),'Use the exact unedited Studio export.');
 requireValid(plan.schema==='studio/change-plan-v2'&&plan.rollbackRequired===true&&plan.deploymentEnabled===false&&
   plan.status==='UNVERIFIED'&&plan.holds?.length===0&&strategies.includes(plan.strategy)&&
   ['Offline only','Offline then isolated VE'].includes(plan.mode)&&Array.isArray(plan.targets)&&
   plan.targets.every(x=>typeof x==='string'&&/^[\w. /:-]+$/.test(x))&&
   Array.isArray(plan.changes)&&plan.changes.length>0&&plan.changes.length<=50,'Unsupported or held plan.');
 requireValid(isDeepStrictEqual(rollout(plan.strategy,plan.targets),plan.rollout),'Target sequence mismatch.');
 if(plan.repository){
   const {provider,url,branch,directory,approval,authentication}=plan.repository;
   requireValid(isDeepStrictEqual(plan.repository,gitSettings(provider,url,branch,directory,approval,authentication)),
     'Invalid repository or approval policy.');
 }
 const levels=new Map();
 for(const row of plan.changes)if(row.inventoryLevel)levels.set(row.module==='ssl'?'ltm':row.module,row.inventoryLevel);
 const edits=plan.changes.map(r=>({...r,requires:r.dependsOn[0]}));
 const checked=prepare(edits,levels);
 requireValid(!checked.holds.length&&isDeepStrictEqual(JSON.parse(JSON.stringify(checked.changes)),plan.changes)&&
    isDeepStrictEqual(checked.rollbackOrder,plan.rollbackOrder),'Task, support, order or command mismatch.');
 return {twoReviewers:plan.repository?.approval==='Two reviewers',ticket:createHash('sha256').update(raw).digest('hex'),change:checked.changes.map(r=>r.command).join('\n')};
}
export function review([action,planFile,baseFile,currentFile,trust,prior,key,out,...extra]){
 const post=action==='postchange';
 const signing=['submit','approve','reject'].includes(action);
 requireValid((signing||post||action==='verify')&&trust&&prior&&
   (action==='submit'?prior==='-':prior!=='-')&&(signing?key&&out:!key&&!out)&&!extra.length,
   'Expected action, plan, baseline, current export, trust, prior receipt or dash, and optional signing key and new receipt path.');
 const {ticket,change,twoReviewers}=reconstruct(readFileSync(planFile));
 const trustBytes=readFileSync(trust);
 const identities=parse(trustBytes);
 requireValid(identities&&typeof identities==='object'&&
   Object.hasOwn(identities,'second_reviewer')===twoReviewers,
   'The trusted reviewer count must match the plan.');
 const readConfig=file=>new TextDecoder('utf8',{fatal:true,ignoreBOM:true}).decode(readFileSync(file));
 const base=readConfig(baseFile),current=readConfig(currentFile);
 requireValid(post||base===current,'Baseline drift detected. Rebuild the plan before signing.');
 const envelope=rust(['review','-'],JSON.stringify({operation:'package',mode:'transaction',target:'17.5.1.6',strict:true,base,change}));
 requireValid(envelope.package&&envelope.pin&&['PASS','REVIEW'].includes(envelope.status),'Rust withheld the package. Check coverage, impact and rollback.');
 const request={operation:'approval',base,current:post?base:current,ticket,pin:envelope.pin,package:envelope.package};
 if(prior!=='-')request.receipt=parse(readFileSync(prior));
 const dir=mkdtempSync('/dev/shm/studio-review-');
 try{
   // Rust parses these exact bytes and rejects duplicate trust fields.
   writeFileSync(dir+'/trust',trustBytes,{mode:0o600,flag:'wx'});
   writeFileSync(dir+'/request',JSON.stringify(request),{mode:0o600,flag:'wx'});
   const result=rust(['review-signatures',dir+'/request',dir+'/trust',...(signing?[action,key,'--out',out]:[])]);
   requireValid(result.rollback_verified===true&&result.pin===envelope.pin&&result.ticket===ticket,
     'Review rejected. Check receipt, trust, signing role, time and plan revision.');
   const {status,state,decision,pin,risk}=result;
   if(post){
     requireValid(state==='APPROVED'&&decision==='APPROVED'&&status==='PASS','Post-change comparison requires the exact approved package with cleared technical checks.');
     const checked=rust(['review','-'],JSON.stringify({operation:'postchange',base,current,package:envelope.package,pin}));
     requireValid(checked.status==='PASS'&&checked.matches_expected===true&&checked.drift_count===0&&checked.rollback_verified===true,
       'Post-change mismatch or unverified recovery. Stop and inspect the target.');
     return {status:'PASS',state:'MODEL_MATCH',ticket,pin,rollbackVerified:true,nativeVerified:false,deploymentEnabled:false};
   }
   return {status,state,decision,ticket,pin,risk,rollbackVerified:true,deploymentEnabled:false};
 }finally{rmSync(dir,{recursive:true,force:true})}
}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href){
 try{
   const result=review(process.argv.slice(2));
   console.log(JSON.stringify(result,null,2));
   process.exitCode=result.status==='PASS'?0:result.status==='REVIEW'?2:1;
 }catch(e){console.error(e.code||e instanceof SyntaxError?'Unable to read input or execute the verifier.':e.message);process.exitCode=1}
}
