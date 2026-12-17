import {DatabaseSync} from 'node:sqlite';
import {createHmac,randomBytes} from 'node:crypto';
import {existsSync,writeFileSync} from 'node:fs';
import {readSecret} from './access.mjs';
import {check} from './public/policy.mjs';

const genesis='0'.repeat(64);
const outcomes=['started','success','denied','failed','queued','blocked','partial'];
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
export function outcome(result){
  if(result?.queued===true)return 'queued';
  if(result?.assessment?.ok===false||result?.state==='blocked')return 'blocked';
  if(result?.results?.some(x=>x.status==='Check device'))return 'partial';
  return 'success';
}
// Construct metadata solely from server results. No user payloads or upstream error strings.
function evidence(op,result){
  const data={};
  if(['plan','work-plan','stage','work-stage','save','sandbox/guided-review'].includes(op)&&hex(result?.hash))data.policy=result.hash;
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
  const file=dir+'/audit.sqlite';
  const keyPath=env.AUDIT_KEY_FILE||dir+'/audit.key';
  if(!env.AUDIT_KEY_FILE&&!existsSync(keyPath)&&!existsSync(file)){
    writeFileSync(keyPath,randomBytes(32).toString('hex'),{mode:0o600,flag:'wx',flush:true});
  }
  const key=readSecret(keyPath);
  const mac=(...items)=>createHmac('sha256',key).update(JSON.stringify(items)).digest('hex');
  const db=new DatabaseSync(file);
  db.exec('PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY,event TEXT NOT NULL,tag TEXT NOT NULL); CREATE TABLE IF NOT EXISTS head(id INTEGER PRIMARY KEY CHECK(id=1),seq INTEGER,tag TEXT,seal TEXT);');
  const initial=mac('head',0,genesis);
  db.prepare('INSERT OR IGNORE INTO head VALUES(1,0,?,?)').run(genesis,initial);
  const readHead=db.prepare('SELECT * FROM head WHERE id=1');
  const last=db.prepare('SELECT seq,tag FROM events ORDER BY seq DESC LIMIT 1');
  const add=db.prepare('INSERT INTO events VALUES(?,?,?)');
  const advance=db.prepare('UPDATE head SET seq=?,tag=?,seal=? WHERE id=1');
  const scan=db.prepare('SELECT * FROM events ORDER BY seq');
  let locked=false;
  function head(){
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
  return {record,report,healthy:()=>!locked,close:()=>db.close()};
}
