// Reserved disposable VE only. The MCP caller cannot supply commands or fixtures.
import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {DatabaseSync} from 'node:sqlite';
import assert from 'node:assert/strict';
import {refresh} from './rc30-coverage.mjs';
import {teardown} from './qualification-recovery.mjs';
export async function fixtures(){
 const db=new DatabaseSync(':memory:'),rows=new Map();
 try{await refresh(db,(id,f,c,text)=>{
   if(text.startsWith('vcmp '))return;
   const extra=new Map([
    ['cm device-group /Common/qa_group { type sync-only }','delete cm device-group /Common/qa_group'],
    ['auth partition qa_tenant { description qa }','delete auth partition qa_tenant'],
    ['sys application service /Common/qa_app { template none }','delete sys application service /Common/qa_app']
   ]);
   const undo=(teardown(text)??extra.get(text.trim()))?.split('\n').sort((a,b)=>Number(b.startsWith('delete ltm virtual '))-Number(a.startsWith('delete ltm virtual ')));
   rows.set(id,{id,text,undo,modules:id.split('/')[2]});
 })}finally{db.close()}
 assert.equal(rows.size,442);
 return [...rows.values()];
}
export async function exercise(args,modules,indexes,isolated=false){
 assert.match(modules,/^[a-z]+(,[a-z]+)*$/);
 assert.ok(indexes.length&&new Set(indexes).size===indexes.length);
 const rows=await fixtures();
 const get=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');
 let script=get('../offline/src/probe.sh')+'\nexpected='+JSON.stringify(modules)+'\n'+get('rc46-lab.sh')+'\n';
 const expected=[];
 for(const i of indexes){
  const {id,text,undo,modules:levels}=rows[i];
  assert.ok(Number.isSafeInteger(i));
  assert.equal(levels,modules);
  assert.ok(undo?.length);
  if(/^net /m.test(text)){
   assert.equal(isolated,true,'Confirm both data adapters are on separate private bridges first');
   assert.ok([393,394,395].includes(i)&&modules==='asm,gtm,ltm');
  }
  assert.ok(undo.every(s=>s==='delete auth partition qa_tenant'||/^delete [a-z0-9 -]+ \/Common\/(qa_[a-zA-Z0-9_.-]+|(?:site|qa|fixed)\.example\.invalid)$/.test(s)));
  script+="exercise "+i+" "+id.split('/')[3]+" "+Buffer.from(text).toString('base64')+" "+undo.map(s=>"'"+s.slice(7)+"'").join(' ')+" </dev/null\n";
  expected.push('RESTORED '+i);
 }
 script+='[ "$(snapshot)" = "$first" ] || exit 90\n';
 const r=spawnSync('/usr/bin/ssh',[...args,'bash -s'],{input:script,encoding:'utf8',timeout:3600000,maxBuffer:65536,stdio:['pipe','pipe','inherit']});
 const results=r.stdout.trim().split('\n');
 if(r.status!==0&&/^(RECOVERED|DRIFT) [0-9]+$/.test(results.at(-1))){
  const done=indexes.slice(0,results.filter(s=>s.startsWith('RESTORED ')).length);
  assert.deepEqual(results.slice(0,done.length),expected.slice(0,done.length));
  console.error('Completed prefix',done.length,results.filter(s=>/^DELTA [A-Z-]+ [A-Z0-9-]+$/.test(s)));
  console.error('exit',r.status,results.at(-1));
  return {result:'INCOMPLETE',rows:done.map(i=>[rows[i].id,rows[i].undo.length])};
 }
 console.error('exit',r.status,results.slice(-3).filter(s=>/^[A-Z0-9_ ]+$/.test(s)));
 assert.equal(r.status,0);
 assert.deepEqual(results,expected);
 return {result:'OBSERVED',rows:indexes.map(i=>[rows[i].id,rows[i].undo.length])};
}
