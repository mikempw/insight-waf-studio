import assert from 'node:assert/strict';
import test from 'node:test';
import data from '../public/qualification-data.mjs';

const ve=data.rows.filter(r=>!r.sources.every(s=>s[0]==='VCMP'));
test('VE accounting separates unsupported hardware, warnings and quarantine from successful replay',()=>{
 assert.equal(ve.length,1410);
 const counts=Object.entries(Object.groupBy(ve,r=>r.status)).map(([key,rows])=>[key,rows.length]);
 assert.deepEqual(Object.fromEntries(counts),{
  ACCEPTED:1066,MCPD_REJECTED:259,INPUT_REJECTED:28,SYNTAX_REJECTED:50,
  MONITOR_WARNING:2,APM_LOG_WARNING:4,INCONCLUSIVE:1
 });
 assert.equal(ve.filter(r=>r.rollback===1).length,949);
 for(const row of ve){
  if(row.status==='INCONCLUSIVE'){
   assert.equal(row.verdict,null);
   assert.ok(row.modules.split(',').includes('ilx'));
  }
  if(row.status!=='ACCEPTED'||row.verdict!=='PASS')assert.ok(!row.rollback);
  if(row.status.endsWith('_REJECTED'))assert.ok(row.sources.every(s=>s[4]&&s[5]));
 }
});
test('every new campaign retains native context and separate offline recovery results',()=>{
 const runs={'rc32-ltm':[24,'asm,ltm'],'rc33-dns':[24,'asm,gtm,ltm'],'rc34-asm':[24,'asm,ltm'],
  'rc35-afm':[24,'afm,asm,gtm,ltm'],'rc36-cross':[16,'afm,asm,gtm,ltm'],'rc38-apm':[16,'apm,ltm']};
 for(const [batch,[n,modules]] of Object.entries(runs)){
  const rows=ve.filter(r=>r.sources.some(s=>s[1].startsWith(batch+' #')));
  assert.equal(rows.length,n);
  for(const row of rows){
   assert.equal(row.version,'17.5.1.6');
   assert.equal(row.build,'0.0.25');
   assert.equal(row.modules,modules);
   assert.equal(row.status,'ACCEPTED');
   if(batch!=='rc38-apm'){
    assert.equal(row.verdict,'PASS');
    assert.equal(row.rollback,1);
    if(batch!=='rc32-ltm')assert.equal(row.nativeRecovery.method,'live');
   }
   else{
    assert.equal(row.structural,true);
    assert.equal(row.verdict,'REVIEW');
    assert.equal(row.rollback,0);
   }
  }
 }
});
