// Run as the unprivileged operator in a disposable container with
// --network none and --init. Only private, one-shot data pipes are mounted.
// Never mount the Docker daemon socket, an SSH key or another controller home.
import {createServer} from 'node:net';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {mkdirSync} from 'node:fs';
import assert from 'node:assert/strict';
import {setTimeout as sleep} from 'node:timers/promises';
process.umask(0o077);
const home='/home/node/paired';
mkdirSync(home,{mode:0o700});
for(const mode of ['deploy','recover']){
 const server=createServer();
 server.listen('/pipes/'+mode+'.sock');
 const [socket]=await once(server,'connection');
 server.close();
 const child=spawn(process.execPath,['/qa/temporal-child.mjs',mode,home],{
  stdio:['pipe','pipe','inherit'],timeout:225000});
 const stopped=once(child,'close');
 child.stdin.on('error',()=>{});
 socket.on('error',()=>child.kill());
 socket.pipe(child.stdin);
 child.stdout.pipe(socket,{end:false});
 const [code]=await stopped;
 socket.end('EXIT '+code+'\n');
 assert.equal(code,mode==='deploy'?73:0);
}
await sleep(500);
console.log('Both container processes finished');
