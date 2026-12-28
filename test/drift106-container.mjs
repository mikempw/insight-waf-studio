// A single disposable worker, private home and local pipe. No Docker daemon,
// SSH key or network is needed by this container.
import {createServer} from 'node:net';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {mkdirSync} from 'node:fs';

process.umask(0o077);
const home='/home/node/recover';
mkdirSync(home,{mode:0o700});
const server=createServer();
server.listen('/pipes/recover.sock');
const [socket]=await once(server,'connection');
server.close();
const child=spawn(process.execPath,['/qa/drift106-child.mjs',home],{
 stdio:['pipe','pipe','inherit'],timeout:365000});
const stopped=once(child,'close');
child.stdin.on('error',()=>{});
socket.on('error',()=>child.kill());
socket.once('close',()=>{if(child.exitCode===null)child.kill()});
socket.pipe(child.stdin);
child.stdout.pipe(socket,{end:false});
const [code]=await stopped;
socket.end('EXIT '+code+'\n');
process.exitCode=code===0?0:1;
