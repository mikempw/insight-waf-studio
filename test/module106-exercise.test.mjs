// Synthetic pinned channels only. The real service setup is inspected but
// never dispatched, and exercise106 is replaced by a local recorder.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {registerHooks} from 'node:module';
import {EventEmitter} from 'node:events';
import {PassThrough,Writable} from 'node:stream';
import {spawnSync} from 'node:child_process';
import {existsSync} from 'node:fs';
import {join} from 'node:path';
import {hash} from '../lib/live-verify.mjs';
import {qualifiedProfile} from './module106-grant.mjs';
import {change,undo} from './rc49-service.mjs';

const args=(id,socket)=>['-T','-F','/dev/null','-S',socket,'-oBatchMode=yes','-oProxyCommand=false','--','root@192.0.2.'+id];
const client=args('20','/client');
const spec=(side='1',platform='linux',wave='reports')=>({side,platform,wave,folder:'/mnt/c/qa/operator',
 storage:'/mnt/c/qa/private',node:'/mnt/c/qa/operator/node'+(platform==='win32'?'.exe':''),child:'/mnt/c/qa/qa106-child.mjs'});
const ref=side=>({name:'F5BIGIP'+side,disposableCopy:true,modules:qualifiedProfile,target:hash('192.0.2.'+side),
 running:hash('fixture'),saved:hash('saved'),point:hash('point'),config:hash('config'),boot:hash('boot')});
const first='PTY 17.5.1.6 0.0.25 nominal Standalone '+hash('fixture')+' '+hash('ltm')+' '+hash('net');
let state;
function reset(options={}){
 state={commands:[],stages:[],writes:[],runs:0,confirmations:0,...options};
}
function spawn(file,argv,options){
 assert.equal(file,'/usr/bin/ssh');
 assert.equal(options.timeout,880000);
 const command=argv.at(-1);
 assert.ok(command.startsWith("/bin/bash -c '")&&command.endsWith("'"));
 state.commands.push(command.slice("/bin/bash -c '".length,-1).replaceAll("'\\''","'"));
 const child=new EventEmitter();
 child.stdout=new PassThrough();
 child.stdin=new Writable({
  write(chunk,_,done){state.writes.push(chunk.toString());done()},
  final(done){
   child.stdout.end(state.restored??'RESTORED\n');
   setImmediate(()=>child.emit('close',state.code??0));
   done();
  }
 });
 child.stdout.write((state.first??first)+'\n'+(state.started??'STARTED')+'\n');
 return child;
}
async function exercise106(trial,guest,origin,confirm,copy,stage){
 assert.equal(arguments.length,6);
 assert.deepEqual(guest,args(trial.side,'/guest'));
 assert.deepEqual(origin,client);
 assert.deepEqual(copy,ref(trial.side));
 state.runs++;
 await confirm();
 stage('synthetic');
 if(state.fail)throw Error('SYNTHETIC_FAILURE');
 return state.empty?[]:[{group:trial.wave}];
}
globalThis.moduleExerciseMock={spawn,exercise106};
const subject=new URL('module106-exercise.mjs?synthetic',import.meta.url).href;
const hooks=registerHooks({resolve(specifier,ctx,next){
 if(ctx.parentURL===subject&&['node:child_process','./qa106.mjs'].includes(specifier))
  return {shortCircuit:true,url:'data:text/javascript,export const {spawn,exercise106}=globalThis.moduleExerciseMock'};
 return next(specifier,ctx);
}});
const {moduleExercise}=await import(subject).finally(()=>{hooks.deregister();delete globalThis.moduleExerciseMock});
const run=(trial=spec(),copy=ref(trial.side),guest=args(trial.side,'/guest'))=>
 moduleExercise(guest,client,async()=>++state.confirmations!==state.deny,copy,name=>state.stages.push(name),trial);

test('Both module-copy slots allow only the three approved waves and a confirmed service close',async()=>{
 for(const side of ['1','2'])for(const platform of ['win32','linux','docker'])for(const wave of ['global','firewall','reports']){
  reset();
  assert.deepEqual(await run(spec(side,platform,wave)),{version:'17.5.1.6',build:'0.0.25',modules:qualifiedProfile,
   platform,wave,batches:[{group:wave}],cleanup:true,productionApproved:false,status:'OBSERVED'});
  assert.equal(state.runs,1);
  assert.equal(state.commands.length,1);
  assert.deepEqual(state.stages,['setup','synthetic','closing']);
  assert.deepEqual(state.writes,['CLOSE\n']);
  assert.equal(state.confirmations,4);
 }
});
test('No worker runs on an original, altered profile, unbound socket, unrelated trial or incomplete handshake',async()=>{
 reset();
 for(const patch of [{disposableCopy:false},{modules:'asm,ltm'},{modules:'afm,asm,avr,ltm'},{target:hash('other')},
  {name:'F5BIGIP2'},{boot:'bad'},{saved:'bad'},{running:hash('bad')+'\n'}])
  await assert.rejects(run(spec(),{...ref('1'),...patch}));
 for(const wave of ['core','settings','priority','browser','other'])await assert.rejects(run(spec('1','linux',wave)));
 await assert.rejects(run(spec(),ref('1'),args('1','/client')));
 await assert.rejects(run(spec(),ref('1'),[...args('1','/guest'),'additional']));
 assert.equal(state.commands.length,0);
 for(const options of [{deny:1},{deny:2},{first:first.replace(hash('fixture'),hash('other'))},
  {first:first.replace('nominal','minimum')},{first:first+' unexpected'},{started:'ABORTED'}]){
  reset(options);
  await assert.rejects(run());
  assert.equal(state.runs,0);
  assert.deepEqual(state.writes,[]);
 }
});
test('No observation on worker interruption, lost reservation or ambiguous restoration',async()=>{
 for(const options of [{deny:3},{deny:4},{fail:true},{empty:true},{restored:'FAILED\n'},
  {restored:'RESTORED\nextra\n'},{code:97}]){
  reset(options);
  await assert.rejects(run());
  assert.equal(state.runs,1);
  assert.deepEqual(state.writes,options.restored||options.code?['CLOSE\n']:[]);
 }
});

const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
test('Setup binds the running image before staging and has no historical priority action',{skip:!existsSync(bash)},async()=>{
 reset();await run();
 const [script]=state.commands;
 assert.ok(script.startsWith('modules='+qualifiedProfile+'\n'));
 assert.ok(!script.includes(change)&&!script.includes(undo)&&!script.includes('pending=yes'));
 assert.ok(script.includes('trap cleanup EXIT'));
 assert.match(script,/read -r -t 770 -u 3 ack .*CLOSE.*same "\$old"/);
 assert.equal(spawnSync(bash,['--noprofile','--norc','-n'],{input:script}).status,0);
 // Execute only the preflight block with all external reads stubbed.
 const begin=script.indexOf('[[ "$first" = "17.5.1.6 0.0.25 nominal Standalone ');
 const end=script.indexOf('batch "${create[@]}" &&');
 assert.ok(begin>0&&end>begin);
 const probe=['set -o pipefail','first=$BASE',
  'sha256sum(){ if [[ $1 = /proc/* ]];then echo "$BOOT";else echo "$SAVED";fi; }',
  'digest(){ cat; }','tmsh(){ printf "%s\\n" "$LEVELS"; }',script.slice(begin,end)].join('\n');
 const levels=qualifiedProfile.split(',').map(id=>'sys provision '+id+' {\n    level nominal\n}').join('\n');
 for(const patch of [{},{BOOT:hash('other')},{SAVED:hash('other')},{BASE:first.slice(4).replace(hash('fixture'),hash('other'))},
  {LEVELS:levels.replace('nominal','minimum')},{LEVELS:levels.replace('avr','apm')}]){
  const env={...process.env,BASE:first.slice(4),BOOT:hash('boot'),SAVED:hash('saved'),LEVELS:levels,...patch};
  const result=spawnSync(bash,['--noprofile','--norc','-c',probe],{env,encoding:'utf8',timeout:5000});
  assert.equal(result.status,Object.keys(patch).length?82:0,result.stderr);
 }
});
