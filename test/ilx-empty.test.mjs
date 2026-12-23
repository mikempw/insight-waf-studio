import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,mkdtempSync,mkdirSync,writeFileSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';

test('ILX inspection refuses residue, unreadable listings, inactive modules and drift',
 {skip:process.platform==='win32'},()=>{
 const root=mkdtempSync(join(tmpdir(),'studio-ilx-'));
 try{
   const archive=join(root,'archive');
   mkdirSync(archive);
   const probe=readFileSync('test/ve-ilx-empty.sh','utf8').replaceAll('\r','')
     .replace('root=/var/ilx/workspaces/Common','root="$TEST_ROOT"');
   const mock=[
     'set -o pipefail',
     'snapshot(){ echo "17.5.1.6 0.0.25 nominal Standalone stable"; }',
     'tmsh(){',
     ' case "$*" in',
     ' "-q show sys failover") echo "Failover active";;',
     ' "-q list sys provision ilx level") echo "level nominal";;',
     ' "-q show sys provision") echo "ilx 1 0 123 0";;',
     ' "-q list ilx workspace one-line") if [[ "$CASE" == workspace ]];then echo workspace;fi;;',
     ' "-q list ilx plugin one-line") if [[ "$CASE" == plugin ]];then echo plugin;fi;;',
     ' "-q list ilx workspace archive") case "$CASE" in archive) echo archive;; error) return 1;; warning) echo warning >&2;; esac;;',
     ' *) return 99;;',
     ' esac',
     '}'
   ].join('\n')+'\n';
   const run=(scenario,setup=mock)=>{
     const r=spawnSync('/bin/bash',['-c',setup+probe],{encoding:'utf8',timeout:5000,
       env:{...process.env,TEST_ROOT:root,CASE:scenario}});
     assert.ifError(r.error);
     if(scenario==='empty'){
       assert.equal(r.status,0,r.stderr);
       assert.equal(r.stdout,'EMPTY_COMMON\n');
     }else{
       assert.notEqual(r.status,0,scenario);
       assert.equal(r.stdout,'',scenario);
     }
   };
   run('empty');
   for(const name of ['workspace','plugin','archive','error','warning'])run(name);
   run('unallocated',mock.replace('ilx 1 0 123 0','ilx 0 0 0 0'));
   run('drift',mock.replace('stable','$BASHPID'));
   writeFileSync(join(archive,'leftover.tgz'),'synthetic');
   run('file');
 }finally{rmSync(root,{recursive:true,force:true})}
});
