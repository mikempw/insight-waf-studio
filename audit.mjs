import {DatabaseSync} from 'node:sqlite';
import {createHmac,randomBytes} from 'node:crypto';
import {existsSync,writeFileSync,statSync,lstatSync,readFileSync} from 'node:fs';
import {readSecret,absoluteSecretPath} from './access.mjs';
import {check} from './public/policy.mjs';

const genesis='0'.repeat(64);
const outcomes=['started','success','denied','failed','queued','blocked','partial'];
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
export function outcome(result){
  if(result?.status==='RECOVERED_FAILURE')return 'failed';
  if(result?.queued===true)return 'queued';
  if(result?.assessment?.ok===false||result?.state==='blocked')return 'blocked';
  if(result?.results?.some(x=>x.status==='Check device'))return 'partial';
  return 'success';
}
// Construct metadata solely from server results. No user payloads or upstream error strings.
function evidence(op,result){
  const data={};
  if(op.startsWith('rehearsal/')&&hex(result?.scope))data.scope=result.scope;
  if((op.startsWith('cve/')||op==='bigip/coverage')&&hex(result?.evidence)){
    data.evidence=result.evidence;
    if(Number.isSafeInteger(result.count)&&result.count>=0)data.count=result.count;
  }
  if(['bigip/checkpoint','bigip/update-preview','bigip/update-inactive','bigip/create-preview','bigip/create-inactive','plan','work-plan','stage','work-stage','save','sandbox/guided-review'].includes(op)&&hex(result?.hash))data.policy=result.hash;
  if(['bigip/update-preview','bigip/update-inactive'].includes(op)&&hex(result?.previous)){
    data.previous=result.previous;
    data.change=result.restore?'restore':'update';
  }
  if(Array.isArray(result?.results)){
    data.targets=result.results.length;
    data.devices=result.results.map(r=>r.device).filter(id=>typeof id==='string'&&/^[a-zA-Z0-9_-]{1,40}$/.test(id));
  }
  if(op==='sandbox/guided-status'&&result?.reported){
    data.verdict=['PASS','FAIL'].includes(result.verdict)?result.verdict:'INCONCLUSIVE';
    data.records=Number.isSafeInteger(result.records)?result.records:0;
    data.restored=result.restored===true;
  }
  return data;
}
export function openAudit(dir,env){
  // A separate, never-written transaction excludes another RC.9 process even
  // between requests. The OS releases it on process exit, including SIGKILL.
  const writer=dir+'/writer.sqlite';
  const guard=new DatabaseSync(writer);
  let db;
  try{
    try{guard.exec('BEGIN EXCLUSIVE')}catch{throw Error('Studio data directory busy or unavailable.')}
    const file=dir+'/audit.sqlite',marker=dir+'/.audit-initialized';
    const fresh=!existsSync(file);
    check(!fresh||!existsSync(marker),'Audit database missing. Restore the verified backup.');
    let anchor;
    if(env.AUDIT_ANCHOR_FILE!==undefined){
      const path=env.AUDIT_ANCHOR_FILE;
      check(absoluteSecretPath(path)&&!fresh,'Audit anchor requires an existing database and an absolute path.');
      anchor=JSON.parse(readFileSync(path,'utf8'));
      check(Number.isSafeInteger(anchor?.sequence)&&anchor.sequence>0&&hex(anchor.tag),'Invalid audit anchor.');
    }
    const keyPath=env.AUDIT_KEY_FILE||dir+'/audit.key';
    if(!env.AUDIT_KEY_FILE&&!existsSync(keyPath)&&fresh){
      writeFileSync(keyPath,randomBytes(32).toString('hex'),{mode:0o600,flag:'wx',flush:true});
    }
    const key=readSecret(keyPath);
    db=new DatabaseSync(file);
    // A replaced lock file would allow a second process to claim ownership.
    const lock=lstatSync(writer,{bigint:true});
    check(lock.isFile()&&lock.nlink===1n,'Invalid audit writer file.');
    function checkStorage(){
      const now=lstatSync(writer,{bigint:true});
      check(now.dev===lock.dev&&now.ino===lock.ino&&now.nlink===1n&&guard.isTransaction,
        'Audit writer lock unavailable.');
      check(readSecret(keyPath)===key,'Audit signing key changed. Restore the original key.');
    }
    const audit=initialize(file,fresh,key,db,guard,checkStorage,anchor);
    if(!existsSync(marker))writeFileSync(marker,'1\n',{flag:'wx',flush:true,mode:0o600});
    return audit;
  }catch(e){
    try{db?.close()}finally{guard.close()}
    throw e;
  }
}
function initialize(file,fresh,key,db,guard,checkStorage,anchor){
  const mac=(...items)=>createHmac('sha256',key).update(JSON.stringify(items)).digest('hex');
  db.exec('PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL;');
  if(fresh){
    db.exec('BEGIN IMMEDIATE; CREATE TABLE events(seq INTEGER PRIMARY KEY,event TEXT NOT NULL,tag TEXT NOT NULL); CREATE TABLE head(id INTEGER PRIMARY KEY CHECK(id=1),seq INTEGER,tag TEXT,seal TEXT);');
    db.prepare('INSERT INTO head VALUES(1,0,?,?)').run(genesis,mac('head',0,genesis));
    db.exec('COMMIT');
  }
  const identity=statSync(file,{bigint:true});
  const version=db.prepare('PRAGMA data_version');
  const initialVersion=version.get().data_version;
  const anchored=db.prepare('SELECT tag FROM events WHERE seq=?');
  const readHead=db.prepare('SELECT * FROM head WHERE id=1');
  const last=db.prepare('SELECT seq,tag FROM events ORDER BY seq DESC LIMIT 1');
  const add=db.prepare('INSERT INTO events VALUES(?,?,?)');
  const advance=db.prepare('UPDATE head SET seq=?,tag=?,seal=? WHERE id=1');
  const scan=db.prepare('SELECT * FROM events ORDER BY seq');
  let locked=false;
  function head(){
    checkStorage();
    if(anchor)check(anchored.get(anchor.sequence)?.tag===anchor.tag,'Audit history does not contain the trusted anchor.');
    const current=statSync(file,{bigint:true});
    check(current.dev===identity.dev&&current.ino===identity.ino&&version.get().data_version===initialVersion,'Audit database changed outside Studio.');
    const h=readHead.get(),tail=last.get();
    check(h&&h.seal===mac('head',h.seq,h.tag)&&h.seq===(tail?.seq??0)&&h.tag===(tail?.tag??genesis),'Audit integrity failure.');
    return h;
  }
  function verify(visit){
    const h=head();
    let seq=0,prev=genesis;
    for(const row of scan.iterate()){
      check(row.seq===++seq&&row.tag===mac('event',seq,prev,row.event),'Audit integrity failure.');
      prev=row.tag;
      if(visit)visit({seq,...JSON.parse(row.event)});
    }
    check(seq===h.seq&&prev===h.tag,'Audit integrity failure.');
    return h;
  }
  verify();
  function record(who,op,status,request,result){
    if(locked)throw Error('Audit unavailable.');
    try{
      db.exec('BEGIN IMMEDIATE');
      const h=head(),seq=h.seq+1;
      const event=JSON.stringify({time:new Date().toISOString(),actor:who?.user||'anonymous',role:who?.role||'none',
        op,status,request,...evidence(op,result)});
      const tag=mac('event',seq,h.tag,event);
      add.run(seq,event,tag);advance.run(seq,tag,mac('head',seq,tag));
      db.exec('COMMIT');
    }catch{
      locked=true;
      try{db.exec('ROLLBACK')}catch{}
      throw Error('Audit unavailable. Inspect storage and integrity before retrying.');
    }
  }
  function report({days=7,actor='',status='',before=Number.MAX_SAFE_INTEGER}={}){
    check([1,7,30,90,0].includes(days)&&typeof actor==='string'&&actor.length<=128&&
      (status===''||outcomes.includes(status))&&Number.isSafeInteger(before)&&before>0,'Invalid report filters.');
    const now=Date.now(),start=days?new Date(now-days*86400000).toISOString():'';
    const counts=Object.fromEntries(outcomes.map(key=>[key,0]));
    const items=[],operations=new Map();
    let total=0,matched=0;
    try{
      const h=verify(row=>{
        if(row.time<start||actor&&row.actor!==actor||status&&status!==row.status)return;
        total++;counts[row.status]++;
        operations.set(row.op,(operations.get(row.op)||0)+1);
        if(row.seq<before)items[matched++%250]=row;
      });
      items.sort((a,b)=>b.seq-a.seq);
      return {generated:new Date(now).toISOString(),days,actor,status,total,counts,operations:Object.fromEntries(operations),
        head:{sequence:h.seq,tag:h.tag},items,next:matched>250?items.at(-1).seq:null};
    }catch{
      locked=true;
      throw Error('Audit verification failed. Inspect storage and integrity.');
    }
  }
  function healthy(){
    if(locked)return false;
    try{head();return true}catch{locked=true;return false}
  }
  return {record,report,healthy,close(){try{db.close()}finally{guard.close()}}};
}
