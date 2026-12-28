// Run as the unprivileged operator in a disposable container with
// --network none and --init. The browser case alone needs loopback
// access via --network host on the isolated Linux test host.
// Never mount the Docker daemon socket, an SSH key or another controller home.
import {createServer} from 'node:net';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {mkdirSync} from 'node:fs';
import assert from 'node:assert/strict';
import {setTimeout as sleep} from 'node:timers/promises';
process.umask(0o077);
const edges=process.argv[2]==='edges';
const script=process.argv[2]==='browser'?'/qa/ui106-child.mjs':'/qa/qa106-child.mjs';
for(const mode of edges?['deploy','recover']:['recover']){
 const home='/home/node/'+mode;
 mkdirSync(home,{mode:0o700});
 const server=createServer();
 server.listen('/pipes/'+mode+'.sock');
 const [socket]=await once(server,'connection');
 server.close();
 const child=spawn(process.execPath,[script,home],{
  stdio:['pipe','pipe','inherit'],timeout:408000});
 const stopped=once(child,'close');
 child.stdin.on('error',()=>{});
 socket.on('error',()=>child.kill());
 if(process.argv[2]==='browser')socket.once('end',()=>{
  if(child.exitCode===null&&child.signalCode===null)child.kill();
 });
 socket.pipe(child.stdin);
 child.stdout.pipe(socket,{end:false});
 const [code]=await stopped;
 socket.end('EXIT '+code+'\n');
 assert.equal(code,0);
}
await sleep(500);
console.log('Container qualification completed');
