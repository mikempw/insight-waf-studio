// Offline checks of the actual plan controller and its private program builder.
// Never open a guest, install a trial grant or substitute qualification data.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {existsSync} from 'node:fs';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {file107Entries,pairedFileFamilies} from '../public/file-scope107.mjs';
import {qualifiedFile} from '../lib/file107-qualification.mjs';
import {requireExtendedQualification} from '../lib/extended-qualification.mjs';
import {pairedState,pairedUndo} from '../lib/paired107.mjs';
import {compileProposal,inverseLines,qualifyTransaction} from '../lib/verified-plan.mjs';
import {planRequest,readback} from '../lib/plan-mcp.mjs';
import {builder} from './temporal-attended.mjs';

const make=await builder();
const digest=text=>createHash('sha256').update(text).digest('hex');
const fingerprint=label=>'17.5.1.6 0.0.25 nominal Standalone '+[label,'ltm','network'].map(digest).join(' ');
const original=fingerprint('before'),changed=fingerprint('after'),untouched=digest('unrelated');
const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const enabled=family=>pairedFileFamilies.includes(family);

test('only explicitly listed file families can opt into admission',()=>{
 assert.ok(Object.isFrozen(pairedFileFamilies));
 assert.equal(new Set(pairedFileFamilies).size,pairedFileFamilies.length);
 assert.ok(pairedFileFamilies.every(id=>['rule','template','lsn','napt','fps','link','request'].includes(id)));
 assert.throws(()=>qualifiedFile('unknown','',''),/FILE107_UNQUALIFIED/);
});

for(const entry of file107Entries){
 const {id:change,family,merge,undo,key}=entry;
 const other=file107Entries.find(candidate=>candidate.key!==key);
 const carrier=['lsn','napt'].includes(family);
 const fps=family==='fps';
 const link=family==='link';
 const request=family==='request';
 const reverse=undo.split('\n');
 const profiles=request?['apm,ltm']:link?['gtm,ltm']:fps?['fps,ltm']:carrier?['cgnat,ltm']:['asm,ltm','apm,ltm'];
 const rows=compileProposal(change);
 const plan={format:2,change,undo,original,changed,untouched};
 test(family+' review binds only an exact ID, file and deletion, never a supplied body or multi-step request',()=>{
  assert.deepEqual(planRequest('review',{change}),{name:'studio_plan_review',arguments:{change}});
  assert.equal(rows.length,1);
  assert.deepEqual(rows[0],{module:entry.choices[0].module,task:entry.choices[0].task,object:entry.choices[0].object,
   key,kind:key.slice(0,key.lastIndexOf(' ')),command:change,merge,extension:true,create:true,family:'paired107',id:family});
  assert.deepEqual(pairedUndo(rows),reverse);
  assert.deepEqual(inverseLines(rows,undo),reverse);
  for(const value of [key,undo,merge,merge.trim(),change+' ',change+'\n',change+'\n'+other.id,change+'\n'+change,
   change+';quit',change.replace('107','108'),change.toUpperCase(),{change},[change]])
   assert.throws(()=>planRequest('review',{change:value}));
  for(const patch of [{merge},{undo},{file:merge},{rows},{receipt:untouched},{target:untouched}])
   assert.throws(()=>planRequest('review',{change,...patch}),/UNEXPECTED_FIELDS/);
  for(const action of ['deploy','rollback']){
   assert.throws(()=>planRequest(action,{change}));
   assert.throws(()=>planRequest(action,{receipt:untouched,change}));
   assert.equal(planRequest(action,{receipt:untouched}).name,'studio_plan_'+action);
  }
  for(const bad of [other.undo,undo+' ',undo+'\n',undo+'\n'+undo,undo+';quit',undo.replace('/Common/','/Other/'),undefined]){
   assert.throws(()=>inverseLines(rows,bad));
   assert.throws(()=>qualifiedFile(family,merge,bad));
   assert.throws(()=>make('rollback',{...plan,undo:bad},rows));
  }
  for(const bad of [other.merge,merge+merge,merge.trim(),request?merge.replace('ending-reject','ending-allow'):link?merge.replace('.36','.37'):fps?merge.replace('description qa','description other'):carrier?merge.replace('/28','/27'):merge.replace('return','return; return')])
   assert.throws(()=>qualifiedFile(family,bad,undo));
  for(const patch of [{id:other.family},{merge:other.merge},{merge:merge+' '},{key:other.key},{object:'/Common/other'},
   {command:other.id},{command:merge},{module:'other'},{extra:'injected'}]){
   const altered=[{...rows[0],...patch}];
   assert.throws(()=>pairedUndo(altered));
   assert.throws(()=>requireExtendedQualification(altered));
   for(const action of ['inspect','deploy','rollback'])assert.throws(()=>make(action,plan,altered));
  }
 });

 for(const modules of profiles){
  test(family+' '+modules+' admission requires paired evidence and absence, then exact presence before retention',async()=>{
   const absent='STUDIO107 '+family+' '+modules+' ABSENT COMPLETE\n';
   const present=absent.replace('ABSENT','PRESENT');
   assert.equal(pairedState(rows,absent,false),true);
   assert.doesNotThrow(()=>readback(rows,present,undo));
   assert.throws(()=>readback(rows,present));
   assert.throws(()=>readback(rows,present,other.undo));
   const invalid=text=>[text.trim(),text+text,text.replace('COMPLETE','PARTIAL'),merge,'',
    ...file107Entries.filter(e=>e!==entry).map(e=>text.replace(family,e.family)),
    ...['apm,asm,ltm','ltm','ltm,asm','asm,ltm','apm,ltm','cgnat,ltm','ltm,cgnat','cgnat,ltm,pem','asm,cgnat,ltm','cgnat',
     'gtm,lc,ltm','ltm,lc,gtm','gtm,ltm','ltm,gtm','lc,ltm','asm,gtm,ltm','fps,ltm','ltm,fps','fps','asm,fps,ltm','cgnat,fps,ltm']
     .filter(value=>!profiles.includes(value)).map(value=>text.replace(modules,value))];
   for(const raw of [present,...invalid(absent)]){
    assert.throws(()=>pairedState(rows,raw,false));
    await assert.rejects(qualifyTransaction(raw,change,original));
   }
   for(const raw of [absent,...invalid(present)])assert.throws(()=>readback(rows,raw,undo));
   if(!enabled(family)){
    assert.throws(()=>requireExtendedQualification(rows),/EXTENDED_UNQUALIFIED/);
    assert.throws(()=>qualifiedFile(family,merge,undo),/FILE107_UNQUALIFIED/);
    await assert.rejects(qualifyTransaction(absent,change,original),/FILE107_UNQUALIFIED/);
    return;
   }
   assert.equal(qualifiedFile(family,merge,undo),true);
   assert.equal(requireExtendedQualification(rows),true);
   const result=await qualifyTransaction(absent,change,original);
   assert.equal(result.undo,undo);
   assert.equal(result.decision,'REVIEW');
   assert.equal(result.baseline,digest(absent));
   assert.equal(result.modeled,digest(absent));
   assert.deepEqual(result.risks.map(row=>row.code),['SEPARATE_INVERSE']);
  });
 }

 test(family+' guest binds the exact merge bytes, namespace guards and inverse across all four actions',()=>{
  for(const action of ['inspect','review','deploy','rollback']){
   const code=make(action,plan,rows);
   assert.ok(Buffer.byteLength(code)<110000);
   assert.equal(code,make(action,plan,compileProposal(change)));
   assert.ok(!code.includes('studio-file107-'));
   assert.ok(code.includes("paired_kind='"+family+"'"));
   assert.ok(code.includes("object='"+key+"'"));
   assert.ok(code.includes('wanted='+digest(merge)));
   assert.ok(code.includes('payload='+Buffer.from(merge).toString('base64')));
   if(carrier){
    const sibling=file107Entries.find(e=>e!==entry&&e.key===key);
    assert.equal(sibling.undo,undo);
    assert.ok(!code.includes('payload='+Buffer.from(sibling.merge).toString('base64')));
    assert.ok(code.includes('cgnat_projection levels'));
    assert.ok(code.includes('list ltm lsn-pool recursive'));
   }
   if(link){
    assert.ok(code.includes('link_read levels empty'));
    assert.ok(code.includes('link_submit_guard "$@" && send_line'));
    assert.ok(code.includes('templates107=$(link_saved) || return 1'));
    assert.ok(code.includes('list gtm datacenter')&&code.includes('list gtm link'));
    for(const bad of [...reverse,reverse.toReversed().join('\n')])
     assert.throws(()=>inverseLines(rows,bad));
   }
   if(request){
    assert.equal(reverse.length,4);
    assert.ok(code.includes('apm policy access-policy'));
    assert.ok(code.includes('apm policy customization-group-set'));
    for(const bad of [reverse.toReversed(),...reverse.map((_,i)=>reverse.toSpliced(i,1))])
     assert.throws(()=>inverseLines(rows,bad.join('\n')));
   }
   if(fps){
    assert.ok(code.includes('fps_projection levels'));
    assert.ok(code.includes('list security anti-fraud profile recursive'));
    assert.ok(code.includes('list security anti-fraud profile qa_fraud'));
   }
   assert.ok(code.includes('file107_preflight ||'));
   assert.ok(code.includes('file107_apply ||'));
   assert.ok(code.includes('POST_INVERSE'));
   assert.ok(code.includes('file107_peers "$extras"'));
   assert.ok(code.includes('saved107=$(sha256sum /config/bigip.conf /config/bigip_base.conf | digest)'));
   assert.equal(code.includes("templates107=$(tmsh -q -c 'cd /; list sys application template recursive' | digest)"),family==='template');
   assert.doesNotMatch(code,/list recursive' 2>\/dev\/null \| stable_virtual_time \| digest/);
   if(action==='inspect')assert.doesNotMatch(code,/^(?:forward|reverse)=\(/m);
   else{
    assert.ok(code.includes("forward=('"+merge+"')"));
    assert.ok(code.includes("reverse=('"+reverse.join("' '")+"')"));
    assert.ok(!code.includes("forward=('"+other.merge+"')"));
   }
  }
 });
 test(family+' generated guest parses in Bash for every action, without execution',
  {skip:!existsSync(bash)&&'Requires Bash'},()=>{
   for(const action of ['inspect','review','deploy','rollback']){
    const r=spawnSync(bash,['--noprofile','--norc','-n'],{input:make(action,plan,rows),encoding:'utf8',windowsHide:true,timeout:15000});
    assert.ifError(r.error);
    assert.equal(r.status,0,r.stderr);
   }
  });
}

test('the shared pool name and deletion do not transfer admission between CGNAT declarations',()=>{
 const [lsn,napt]=['lsn','napt'].map(family=>file107Entries.find(e=>e.family===family));
 assert.equal(lsn.key,napt.key);
 assert.equal(lsn.undo,napt.undo);
 for(const [entry,sibling] of [[lsn,napt],[napt,lsn]]){
  const [row]=compileProposal(entry.id);
  assert.throws(()=>qualifiedFile(entry.family,sibling.merge,entry.undo));
  assert.throws(()=>compileProposal(entry.id+'\n'+sibling.id));
  for(const patch of [{merge:sibling.merge},{id:sibling.family},{command:sibling.id},
   {task:sibling.choices[0].task},{merge:sibling.merge,id:sibling.family,command:sibling.id}]){
   const altered=[{...row,...patch}];
   assert.throws(()=>pairedUndo(altered));
   assert.throws(()=>requireExtendedQualification(altered));
  }
 }
});
