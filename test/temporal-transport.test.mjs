// Synthetic pipes only. Exercise the real MCP plan adapter and journal. The
// worker has no SSH transport and the supervisor never issues a device write.
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {once} from 'node:events';
import {PassThrough} from 'node:stream';
import {spawn} from 'node:child_process';
import {registerHooks} from 'node:module';
import {DatabaseSync} from 'node:sqlite';
import {existsSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {hash,change} from '../lib/live-verify.mjs';
import {nativePath} from '../lib/plan-runtime.mjs';
import {attendedEndpoint} from './temporal-child.mjs';
import {attendedLines} from './temporal-attended.mjs';

async function worker(){
 const actor=new URL('../lib/plan-mcp.mjs?pipe-test',import.meta.url).href;
 const hooks=registerHooks({resolve(name,context,next){
  if(context.parentURL===actor&&name==='./plan-runtime.mjs')
   return {shortCircuit:true,url:'data:text/javascript,export const openGuest=(guest,program)=>guest(program)'};
  return next(name,context);
 }});
 const {callPlan}=await import(actor);
 hooks.deregister();
 const endpoint=attendedEndpoint({onFault(){process.exit(2)}});
 const db=new DatabaseSync(':memory:');
 const host={...endpoint,db,target:hash('example'),actor:hash('operator')};
 const {receipt}=await callPlan('review',{change},host);
 await assert.rejects(callPlan('deploy',{receipt},host),{message:'SERVICE'});
 const history=db.prepare('SELECT stage FROM history ORDER BY rowid').all().map(r=>r.stage);
 db.close();
 await endpoint.send({type:'rejected',history});
 endpoint.close();
 process.stdin.destroy();
}

if(process.argv[2]==='--pipe-worker')await worker();
else {
 test('pre-dispatch refusal releases the guest before the worker waits for its exit',
  {skip:!existsSync(nativePath)&&'Requires the native verifier',timeout:25000},async t=>{
   const app=spawn(process.execPath,[fileURLToPath(import.meta.url),'--pipe-worker'],
    {windowsHide:true,stdio:['pipe','pipe','inherit'],timeout:20000});
   const exited=once(app,'close');
   t.after(async()=>{if(app.exitCode===null)app.kill();await exited});
   const sample='A'.repeat(16);
   const inventory=Buffer.from('ltm node /Common/qa_backend_b { address 192.0.2.1 }\n'+
    'ltm pool /Common/qa_origin { members { /Common/qa_backend_b:8443 { address 192.0.2.1 priority-group 5 } } }\n').toString('base64');
   const state='17.5.1.6 0.0.25 nominal Standalone '+['before','ltm','net'].map(hash).join(' ');
   const send=value=>app.stdin.write(JSON.stringify(value)+'\r\n');
   const actions=['inspect','review','inspect','deploy'],verbs=[],history=[];
   let guest,probe=0,aborts=0;
   for await(const line of attendedLines(app,()=>guest)){
    const msg=JSON.parse(line);
    switch(msg.type){
     case 'confirm':send({ok:true});break;
     case 'open':{
      assert.ok(!guest&&actions.length);
      const action=actions.shift();
      guest={stdin:new PassThrough()};
      send({line:'PTY '+state});
      send({line:'INFO '+hash('boot')+' '+hash('untouched')});
      send({line:inventory});
      if(action==='inspect'){
       send({line:'CLOSED'});send({closed:0});guest=null;
      }else send({line:'READY'});
      break;
     }
     case 'verb':
      verbs.push(msg.verb);
      assert.equal(msg.verb,'CLOSE');
      send({line:'CLOSED'});send({closed:0});guest=null;break;
     case 'probe':
      assert.equal(msg.phase,'before');
      send({sample:++probe===1?sample:'?'.repeat(16)});break;
     case 'eof':
      assert.equal(guest.stdin.writableEnded,true);
      aborts++;
      send({closed:94});guest=null;break;
     case 'rejected':history.push(...msg.history);break;
     default:assert.fail('Unexpected request');
    }
   }
   assert.deepEqual(await exited,[0,null]);
   assert.deepEqual(actions,[]);
   assert.deepEqual(verbs,['CLOSE']);
   assert.deepEqual(history,['REVIEWED']);
   assert.equal(probe,2);
   assert.equal(aborts,1);
  });
 test('worker EOF closes guest input while the request loop is waiting on guest output',async()=>{
  for(const lost of [true,false]){
   const app={stdin:new PassThrough(),stdout:new PassThrough()};
   const guest={stdin:new PassThrough()};
   const lines=attendedLines(app,()=>guest);
   // The request loop cannot consume another message until guest EOF.
   const done=once(guest.stdin,'finish');
   if(lost)app.stdout.end();
   else {app.stdout.write('{"type":"eo');app.stdout.write('f"}\r\n')}
   await done;
   assert.equal(guest.stdin.readableLength,0);
   lines.close();
  }
 });
 test('supervisor loss releases pending requests and a guest and prevents later waits',async()=>{
  const input=new PassThrough(),output=new PassThrough();
  let faults=0;
  const ep=attendedEndpoint({input,output,onFault:()=>faults++});
  const guest=ep.guest('synthetic');
  const ended=once(guest,'close');
  const confirmation=assert.rejects(ep.confirm(),/SUPERVISOR_CLOSED/);
  input.end();
  await confirmation;
  assert.deepEqual(await ended,[null]);
  assert.equal(faults,1);
  await assert.rejects(ep.confirm());
  ep.close();
 });
 test('split CRLF and delayed terminal close do not send a second EOF',async()=>{
  const input=new PassThrough(),output=new PassThrough();
  let faults=0;
  const ep=attendedEndpoint({input,output,onFault:()=>faults++});
  const guest=ep.guest('synthetic');
  const ended=once(guest,'close');
  input.write('{"line":"CLO');
  input.write('SED"}\r');
  input.write('\n');
  guest.stdin.end();guest.stdin.end();
  input.write('{"closed":0}\n');
  assert.deepEqual(await ended,[0]);
  assert.equal(faults,0);
  assert.deepEqual(JSON.parse(output.read().toString()),{type:'open',hash:hash('synthetic')});
  ep.close();
 });
}
