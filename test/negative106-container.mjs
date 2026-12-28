// Start in the extracted operator image with --network none. The only
// writable mount is a fresh private pipe directory shared with the runner.
import {createServer} from 'node:net';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
process.umask(0o077);
const server=createServer();
server.listen('/pipes/recover.sock');
const [socket]=await once(server,'connection');
server.close();
const child=spawn(process.execPath,['/qa/negative106-child.mjs'],{
 stdio:['pipe','pipe','inherit'],timeout:95000});
const stopped=once(child,'close');
child.stdin.on('error',()=>{});
socket.once('error',()=>child.kill());
socket.once('close',()=>{if(child.exitCode===null)child.kill()});
socket.pipe(child.stdin);
child.stdout.pipe(socket,{end:false});
const [code]=await stopped;
socket.end('EXIT '+code+'\n');
process.exitCode=code===0?0:1;
