// Admin-only replacement of an existing, detached policy on a standalone lab VE.
import {DatabaseSync} from 'node:sqlite';
import {createCipheriv,createDecipheriv,hkdfSync,randomBytes,randomUUID} from 'node:crypto';
import {existsSync,writeFileSync} from 'node:fs';
import {readSecret} from './access.mjs';
import {workspaceRecord,sha,render,uploadPolicy,importPolicy} from './fleet.mjs';
import {inactiveProfile,newRecord} from './inactive.mjs';
import {exportCopy} from './connections.mjs';
import {compareExport} from './compatibility.mjs';
import {changes,parse} from './public/document.mjs';
import {validateExistingPatch} from './public/entities.mjs';
import {check} from './public/policy.mjs';

// A separate encryption key and authenticated metadata bind each snapshot to
// the device, policy, build, actor and time. Never include policy JSON in audit.
export function openRevisions(dir,env){
  const file=dir+'/revisions.sqlite',marker=dir+'/.revisions-initialized';
  check(existsSync(file)||!existsSync(marker),'Revision database missing. Restore the verified backup.');
  const key=hkdfSync('sha256',readSecret(env.AUDIT_KEY_FILE||dir+'/audit.key'),'studio','inactive revisions v1',32);
  const db=new DatabaseSync(file);
  db.exec('PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL;');
  if(!existsSync(marker)){
    db.exec('CREATE TABLE IF NOT EXISTS versions(id TEXT PRIMARY KEY,scope TEXT,meta TEXT,iv BLOB,tag BLOB,content BLOB)');
    writeFileSync(marker,'1',{flag:'wx',mode:0o600,flush:true});
  }
  const all=db.prepare('SELECT meta FROM versions WHERE scope=? ORDER BY rowid DESC');
  const one=db.prepare('SELECT * FROM versions WHERE scope=? AND id=?');
  function load(scope,id){
    check(typeof id==='string','Select a saved version.');
    const row=one.get(scope,id);
    check(row,'Version unavailable for this device, policy and build.');
    try{
      const dec=createDecipheriv('aes-256-gcm',key,row.iv);
      dec.setAAD(Buffer.from(JSON.stringify([scope,id,row.meta])));
      dec.setAuthTag(row.tag);
      const raw=Buffer.concat([dec.update(row.content),dec.final()]).toString();
      check(sha(raw)===JSON.parse(row.meta).hash,'Snapshot hash mismatch.');
      return raw;
    }catch{throw Error('Cannot authenticate the saved version. Check the backup and key.')}
  }
  function save(scope,record,actor,reason){
    const id=randomUUID(),iv=randomBytes(12),raw=render(record.doc);
    const meta=JSON.stringify({id,hash:sha(raw),actor,reason,time:Date.now()});
    const enc=createCipheriv('aes-256-gcm',key,iv);
    enc.setAAD(Buffer.from(JSON.stringify([scope,id,meta])));
    const data=Buffer.concat([enc.update(raw),enc.final()]);
    const {n,used}=db.prepare('SELECT count(*) n, coalesce(sum(length(content)),0) used FROM versions').get();
    check(n<500&&used+data.length<=128*1024*1024,'Version storage full. Archive the volume before any further writes.');
    db.prepare('INSERT INTO versions VALUES(?,?,?,?,?,?)').run(id,scope,meta,iv,enc.getAuthTag(),data);
    check(load(scope,id)===raw,'Could not verify the saved version.');
    return id;
  }
  return {list:scope=>all.all(scope).map(x=>JSON.parse(x.meta)),save,load,close:()=>db.close()};
}

function permitted(before,after){
  check(before.name===after.name,'The policy name must stay unchanged.');
  const diff=changes(before,after);
  check(diff.length>0,'This version already matches BIG-IP.');
  check(diff.length<=500,'Review smaller changes, up to 500 differences at once.');
  // Wizard policies can use all creation fields in both directions. For
  // expanded exports only allow specific edits to existing declarations.
  const simple=p=>{
    const {description,...settings}=p;
    newRecord(JSON.stringify({policy:settings}));
  };
  let wizard=true;
  try{simple(before);simple(after)}catch{wizard=false}
  for(const {path,before:a,after:b} of diff){
    if(path[0]==='description'){
      check(path.length===1&&[a,b].every(v=>v===undefined||typeof v==='string'&&v.length<=1024),'Check the description.');
      continue;
    }
    if(wizard||path.length===1&&path[0]==='enforcementMode')continue;
    const violations=path[0]==='blocking-settings'&&path[1]==='violations';
    const [key,index,field,...extra]=violations?path.slice(1):path;
    check((violations||key!=='violations')&&Number.isInteger(index)&&typeof field==='string'&&!extra.length,
      'Expanded exports support mode, description and existing rule settings. Download other changes for review.');
    for(const p of [before,after]){
      const row=(violations?p['blocking-settings']:p)[key]?.[index];
      validateExistingPatch(key,row,{[field]:row?.[field]});
    }
  }
  return diff.length;
}

export async function manageInactive({session,saved,call,refresh},body,op,store,actor){
  const prior=session.replacement;
  delete session.replacement;
  const policy=body.policy;
  const source=session.rows.find(r=>r.id===policy);
  check(source?.partition==='Common'&&/^[\w-]{1,160}$/.test(policy),'Select a current policy in Common.');
  const name=source.name,fullPath='/Common/'+name,path='/mgmt/tm/asm/policies/'+policy;
  const results=[{device:saved.id}];
  const writing=op==='update-inactive',restore=body.version!==undefined;
  const change=writing||op==='update-preview';
  const fresh=()=>check(prior&&prior.ticket===body.ticket&&prior.until>Date.now()&&
    prior.policy===policy&&prior.version===body.version&&body.confirm===name,'Review this exact change and confirm the policy name again.');
  if(writing)fresh();
  if(change&&!restore)check(session.lastExport?.policy===policy&&session.lastExport.original===body.original,
    'Reopen this policy as JSON on the connected BIG-IP before updating.');
  if(restore)check(body.raw===undefined,'A restore uses only the saved version.');
  async function detached(){
    const row=await call(path);
    check(row.id===policy&&row.name===name&&(row.fullPath??'/'+row.partition+'/'+row.name)===fullPath&&
      (row.partition??'Common')==='Common'&&row.active===false&&
      Array.isArray(row.virtualServers)&&!row.virtualServers.length&&
      (row.manualVirtualServers===undefined||Array.isArray(row.manualVirtualServers)&&!row.manualVirtualServers.length),
      'Only a verified inactive policy with no virtual servers can be updated or restored.');
    return row.enforcementMode;
  }
  async function capture(){
    const rows=await refresh();
    const matches=rows.filter(r=>r.partition==='Common'&&r.name===name);
    check(matches.length===1&&matches[0].id===policy,'The policy identity changed. Refresh the device.');
    const mode=await detached();
    const {raw}=await exportCopy(call,policy,'json');
    const current=workspaceRecord(raw);
    check(parse(raw)?.policy&&current.doc.policy.name===name&&mode===current.doc.policy.enforcementMode,
      'BIG-IP returned a different policy or enforcement mode.');
    const target=await inactiveProfile(call,current.doc);
    check(await detached()===mode,'The mode changed during export.');
    return {current,original:sha(raw),target,rows};
  }
  const {current,original,target}=await capture();
  const scope=sha(JSON.stringify([saved.id,saved.host,session.address,saved.fingerprint,policy,fullPath,target.version,target.build]));
  const common={name,fullPath,host:saved.host,target,results,hash:current.hash};
  if(!change){
    check(['checkpoint','history'].includes(op),'Unknown version operation.');
    if(op==='checkpoint')store.save(scope,current,actor,'Manual checkpoint');
    return {...common,versions:store.list(scope)};
  }
  if(!restore)check(original===body.original,'BIG-IP changed since you opened this copy. Reopen it and review the changes.');
  const next=workspaceRecord(restore?store.load(scope,body.version):body.raw);
  const count=permitted(current.doc.policy,next.doc.policy);
  const reviewed={...common,restore,previous:current.hash,hash:next.hash};
  const profile=JSON.stringify(target);
  check(JSON.stringify(await inactiveProfile(call,next.doc))===profile,'The device profile changed.');
  const binding=sha(JSON.stringify([scope,profile,current.hash,next.hash]));
  if(!writing){
    const ticket=randomUUID(),until=Date.now()+300000;
    session.replacement={ticket,until,policy,version:body.version,binding};
    return {...reviewed,ticket,until,count,
      before:render(current.doc),preview:render(next.doc)};
  }
  fresh();
  check(prior.binding===binding,'The device or policy changed. Review again.');
  const backup=store.save(scope,current,actor,restore?'Before restore':'Before update');
  const filename=await uploadPolicy(next,call);
  const last=await capture();
  check(last.current.hash===current.hash&&JSON.stringify(last.target)===profile,'Policy or device changed during upload. No import sent.');
  fresh();
  delete session.lastExport;
  const link='https://localhost'+path;
  try{
    const task=await importPolicy(call,{filename,policyReference:{link}});
    const ref=task.result?.policyReference?.link;
    check(ref===undefined||ref.split('?')[0]===link,'Unexpected import reference.');
    const readback=await capture();
    check(JSON.stringify(readback.target)===profile,'Device changed during import.');
    compareExport(render(readback.current.doc),next.doc,fullPath);
    return {...reviewed,backup,verified:true,id:saved.id,policy,rows:readback.rows};
  }catch(e){
    if(e.expired)session.until=0;
    return {...reviewed,backup,verified:false,results:[{device:saved.id,status:'Check device'}],
      message:'Import or verification was inconclusive. Inspect BIG-IP tasks and the current policy before retrying. The previous version was saved.'};
  }
}
