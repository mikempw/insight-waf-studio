import {test} from 'node:test';
import assert from 'node:assert/strict';
import {operations} from '../public/shared-operations.mjs';
import {operations as afm} from '../public/afm-operations.mjs';

const [category,dos]=operations;
const levels=(...modules)=>modules.map(m=>'sys provision '+m+' { level nominal }\n').join('');
const ltm=levels('ltm');
const provisioned=levels('ltm','asm','dos');
const body='sys url-db url-category Common/qa_category {\n    display-name qa\n}\n';
const profile='security dos profile /Common/qa_dos { description qa }\n';

// Synthetic scoped listings exercise the controller grammar. No successful
// assertion here represents a committed appliance recovery.
test('detached category examples compile to their exact isolated commands on either shared profile',()=>{
 for(const module of ['apm','asm','urldb']){
  const base=levels('ltm',module);
  for(const name of ['qa_category','rc91_category']){
   const row={module:'urldb',task:'Category',object:'/Common/'+name,value:'qa'};
   const forward='create sys url-db url-category /Common/'+name+' display-name qa';
   assert.equal(category.compile(row),forward);
   assert.deepEqual(category.parse(forward),{object:row.object,value:row.value});
   assert.equal(category.inverse(row,base),'delete sys url-db url-category /Common/'+name);
   const after=base+body.replace('qa_category',name);
   assert.equal(category.readback(row,after),true);
   assert.equal(category.readback(row,after.replace('Common/','/Common/')),true);
   assert.equal(category.readback(row,after.replaceAll('\n','\r\n')),true);
   assert.throws(()=>category.inverse(row,after));
   assert.throws(()=>category.inverse(row,base,[row]));
  }
 }
});

test('URL category readback requires the full, unique declaration, intact provisioning and exact display name',()=>{
 const post=provisioned+body;
 for(const raw of [null,'',ltm,body,levels('asm'),levels('ltm','dos'),provisioned+ltm,post+body,
  post+body.replace('qa_category','QA_CATEGORY'),post.trim().slice(0,-1),post+'malformed',
  post.replace('Common/',''),post.replace('qa_category','QA_CATEGORY'),post.replace('asm','ASM')]){
  assert.throws(()=>category.inverse(category,raw));
  assert.equal(category.readback(category,raw),false);
 }
 for(const raw of [post.replace('qa_category','qa_category_second'),post.replace('display-name qa',''),
  post.replace('display-name qa','display-name changed'),post.replace('display-name qa','display-name qa urls { }'),
  post.replace('display-name qa','display-name qa display-name qa'),
  provisioned+'other block { '+body+' }\n',provisioned+'other block { description "'+body.trim()+'" }\n']){
  assert.equal(category.readback(category,raw),false);
 }
 assert.equal(category.readback({...category,command:category.compile(category)+' '},post),false);
 assert.throws(()=>category.inverse({...category,command:'create arbitrary'},provisioned));
});

test('shared DoS is the same detached AFM operation, with one inverse and no thresholds or attachment',()=>{
 const original=afm.find(op=>op.task==='DoS profile');
 assert.deepEqual(dos.requires,['dos']);
 assert.equal(dos.compile(dos),original.compile(original));
 assert.equal(dos.compile(dos),'create security dos profile /Common/qa_dos description qa');
 assert.equal(dos.inverse(dos,provisioned),'delete security dos profile /Common/qa_dos');
 assert.throws(()=>dos.inverse(dos,levels('ltm','asm')));
 assert.throws(()=>dos.inverse(dos,provisioned,[original]));
 assert.throws(()=>dos.inverse(dos,provisioned,[dos]));
 assert.throws(()=>dos.inverse(dos,provisioned+profile));
 assert.equal(dos.readback(dos,provisioned+profile),true);
 assert.equal(dos.readback(dos,provisioned+profile.replace('qa }','qa application { } }')),false);
 assert.equal(dos.readback(dos,levels('ltm','asm')+profile),false);
 assert.equal(dos.readback(original,provisioned+profile),false);
});

test('shared operations reject injected commands, action changes and out-of-scope paths',()=>{
 for(const op of operations){
  const command=op.compile(op);
  assert.equal(op.compile(op.parse(command)),command);
  for(const invalid of [null,{},command+' ',command+'\n',command+' ; quit',command+' description more',
   command.replace('create','modify'),command.replace('create','delete'),command.replace('/Common/','/Tenant/'),
   command+'\n'+command]){
   assert.equal(op.parse(invalid),null);
  }
  for(const invalid of [null,{},'','none','a b','a;quit','a\n','0','x/y','x'.repeat(64)]){
   assert.throws(()=>op.compile({...op,value:invalid}));
   assert.throws(()=>op.compile({...op,object:typeof invalid==='string'?'/Common/'+invalid:invalid}));
  }
  assert.throws(()=>op.compile({...op,module:'ltm'}));
  assert.throws(()=>op.compile({...op,task:'Other'}));
 }
});
