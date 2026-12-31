// Synthetic controller projections and in-process tmsh stand-ins only.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,existsSync} from 'node:fs';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {operations} from '../public/access-operations.mjs';
import {carrierRow,carrierUndo,carrierQualify,carrierReadback} from '../lib/carrier107.mjs';
import {groups} from './rc29-module-groups.mjs';

const operation=task=>operations.find(op=>op.task===task);
const lsn=operation('LSN pool'),napt=operation('Translation settings');
const pem=operation('Enforcement policy'),fps=operation('Protection profile');
const network='192.0.2.0/28';
const fixtures=new Map([
 [lsn,'ltm lsn-pool /Common/qa_lsn { members { '+network+' } }'],
 [napt,groups.services.inputs.cgnat.replace('/Common/qa_pool','/Common/qa_lsn')],
 [pem,groups.services.inputs.pem],
 [fps,groups.edge.inputs.fps]
]);
const combined=['apm','asm','cgnat','fps','ltm','pem'];
const minimal=op=>op===fps?['fps','ltm']:['cgnat','ltm','pem'];
const prior=op=>op===fps?groups.edge.levels:op===lsn?['asm','cgnat','ltm']:groups.services.levels;
const levels=names=>names.map(id=>'sys provision '+id+' {\n    level nominal\n}\n').join('')+
 'sys provision gtm { level none }\n';
const marker=op=>'# studio-carrier '+op.kind+' '+op.object+'\n';
const before=op=>levels(minimal(op))+marker(op);
const parsed=op=>carrierRow(op.compile(op));
const undo=op=>'delete '+op.kind+' '+op.object;

for(const [op,listing] of fixtures){
 const command=op.compile(op),row=parsed(op);
 const base=before(op),post=base+listing+'\n';
 test(op.task+' binds the existing wizard, exact scoped field projection and inverse',()=>{
  const {module,kind,task,object,value}=op;
  assert.deepEqual(row,{module,kind,task,object,value,command,key:kind+' '+object,
   extension:true,create:true,family:'carrier'});
  assert.equal(command,'create '+listing.slice(0,-2).replace(' { ',' ').replace('members {','members add {').replace('rules {','rules add {'));
  for(const profile of [minimal(op),prior(op),combined]){
   const initial=levels(profile)+marker(op);
   assert.deepEqual(carrierQualify([row],initial),[undo(op)]);
   assert.equal(carrierReadback(row,initial+listing+'\n',undo(op),initial),true);
  }
  assert.equal(carrierReadback(row,post.replaceAll('\n','\r\n'),undo(op),base),true);
  assert.equal(carrierUndo(row,undo(op)),true);
  assert.throws(()=>carrierQualify([row],post),/CARRIER_EXISTS/);
  assert.throws(()=>carrierReadback(row,base,undo(op)),/CARRIER_READBACK/);
  assert.throws(()=>carrierReadback(row,post,undo(op),levels(combined)+marker(op)),/CARRIER_DRIFT/);
  assert.throws(()=>carrierReadback(row,post,undo(op),post),/CARRIER_DRIFT/);
  for(const rows of [[],row,null,[row,row]])assert.throws(()=>carrierQualify(rows,base),/CARRIER_SINGLE/);
  for(const bad of [command,null,undo(op)+'\n',undo(op)+' extra',undo(op).replace('/Common/','/Tenant/')]){
   assert.equal(carrierUndo(row,bad),false);
   assert.throws(()=>carrierReadback(row,post,bad),/CARRIER_INVERSE/);
  }
 });
 test(op.task+' rejects altered proposal identity and ambiguous or incomplete inventories',()=>{
  for(const patch of [{module:'other'},{task:'other'},{kind:'other'},{value:'different'},{object:'/Common/different'},
   {family:'other'},{command:command+' '},{key:'other'},{create:false},{extension:false},{deploymentEnabled:true}]){
   const forged={...row,...patch};
   assert.equal(carrierUndo(forged,undo(op)),false);
   assert.throws(()=>carrierQualify([forged],base),/CARRIER_ROW/);
   assert.throws(()=>carrierReadback(forged,post,undo(op)),/CARRIER_ROW/);
  }
  for(const invalid of [null,undefined,'',command+';',command+' extra',command+'\n',command+'\n'+command,
   command.replace('/Common/','/Tenant/'),...['all','default','glob','Recursive','none','regex','../name']
    .map(s=>command.replace(op.object,'/Common/'+s))])assert.equal(carrierRow(invalid),null);
  for(const bad of [base.replace(marker(op),''),base+marker(op),base.replace(op.object,'/Common/Other'),
   base.replace('level nominal','level minimum'),base.replace('level none','level nominal'),
   base.replace('level nominal','level none'),'sys provision ltm { level nominal }\n'+base,
   'sys provision bad { level nominal }\n'+base,base+listing.replace(op.object,'/Common/other')+'\n',
   post+listing+'\n',post.replace(op.value,op===lsn||op===napt?'192.0.2.16/28':'other'),
   post.replace(' }\n', ' other value }\n'),post+'# warning\n',base+'\0',base+' '.repeat(65536)]){
   assert.throws(()=>carrierQualify([row],bad));
   assert.throws(()=>carrierReadback(row,bad,undo(op)));
  }
 });
}
test('member-only and NAPT pools stay distinct, with one aligned network and fixed translation limits',()=>{
 for(const op of [lsn,napt]){
  const other=op===lsn?napt:lsn;
  assert.throws(()=>carrierReadback(parsed(op),before(op)+fixtures.get(other)+'\n',undo(op)));
  for(const value of ['192.0.2.1/28','192.0.2.0/29','192.00.2.0/28','127.0.0.0/28',
    '169.254.0.0/28','224.0.0.0/28','192.0.2.0/28 192.0.2.16/28'])
   assert.equal(carrierRow(op.compile(op).replace(network,value)),null);
  const custom={...op,object:'/Common/New_pool-2',value:'198.51.100.16/28'};
  const body=fixtures.get(op).replace(op.object,custom.object).replace(network,custom.value);
  assert.deepEqual(carrierQualify([parsed(custom)],before(custom)),[undo(custom)]);
  assert.equal(carrierReadback(parsed(custom),before(custom)+body+'\n',undo(custom)),true);
 }
 for(const [op,field,changed] of [[napt,'napt','other'],[napt,'4000-5000','4000-5001'],[napt,'100','101'],
  [pem,'precedence 10','precedence 20'],[pem,'gate-status enabled','gate-status disabled'],[pem,'qa_gate','recursive']]){
  assert.equal(carrierRow(op.compile(op).replace(field,changed)),null);
  assert.throws(()=>carrierReadback(parsed(op),before(op)+fixtures.get(op).replace(field,changed)+'\n',undo(op)));
 }
 assert.equal(carrierRow(operations[0].compile(operations[0])),null);
});

const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const shell=readFileSync(new URL('../lib/carrier107.sh',import.meta.url),'utf8').replaceAll('\r\n','\n');
const program=[shell,'tmsh(){',
 ' [[ $# == 3 && $1 == -q && $2 == -c && $3 == "$QUERY" ]] || return 2',
 ' printf "%s" "$RAW"; return "$RESULT"',
 '}','carrier_inventory "$KIND" "$TARGET"'].join('\n');
function project(op,raw,{error=false,code=0,kind=op.kind,target=op.object}={}){
 const result=spawnSync(bash,['--noprofile','--norc','-c',program],{encoding:'utf8',timeout:15000,
  env:{...process.env,RAW:raw,RESULT:String(code),KIND:kind,TARGET:target,QUERY:'cd /; list '+op.kind+' recursive'}});
 assert.ifError(result.error);
 assert.equal(result.stderr,'');
 assert.equal(result.status,error?1:0,raw);
 if(error)assert.equal(result.stdout,'');
 return result.stdout;
}
const native=(op,body)=>op.kind+' '+op.object.slice(1)+' {\n    '+body+'\n}\n';
test('guest emits exactly one complete projected inventory after a successful read',{skip},()=>{
 for(const [op,body] of [[lsn,'members { 192.0.2.0/28 }'],[fps,'description qa'],
  [napt,'client-connection-limit 100\n    members { 192.0.2.0/28 }\n    mode napt\n    translation-port-range 4000-5000'],
  [pem,'rules {\n        qa_gate {\n            gate-status enabled\n            precedence 10\n        }\n    }\n    status enabled']]){
  const base=levels(minimal(op))+project(op,'');
  assert.equal(base,before(op));
  const post=levels(minimal(op))+project(op,native(op,body));
  assert.equal(post,base+fixtures.get(op)+'\n');
  assert.equal(carrierReadback(parsed(op),post,undo(op),base),true);
 }
});
test('guest withholds diagnostics and refuses partial reads, extra fields, siblings and mixed pools',{skip},()=>{
 const ok=native(fps,'description qa');
 for(const raw of ['',ok,'STUDIO_CARRIER_END\n'])project(fps,raw,{code:1,error:true});
 for(const raw of [ok.slice(0,-2),ok+ok,ok.replace('qa_fraud','qa_other'),ok+'private detail\n',
  ok.replace('description qa','description "unrelated text"'),ok.replace('description qa','description qa\n    extra yes')])
  project(fps,raw,{error:true});
 for(const raw of ['members { 192.0.2.1/28 }','members { 192.0.2.0/28 192.0.2.16/28 }',
  'mode napt members { 192.0.2.0/28 }','members { 192.0.2.0/28 } mode napt mode napt client-connection-limit 100'])
  project(lsn,native(lsn,raw),{error:true});
 project(pem,native(pem,'status enabled rules { qa_gate { precedence 10 gate-status disabled } }'),{error:true});
 project(fps,'',{kind:'sys file',error:true});
 project(fps,'',{target:'/Common/recursive',error:true});
});
