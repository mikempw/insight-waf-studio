// One disposable, network-isolated Docker worker. Mount the QA files
// read-only in /qa and a private per-run socket directory at /pipes.
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {lstatSync,mkdirSync} from 'node:fs';
import {createServer} from 'node:net';

process.umask(0o077);
const dir=lstatSync('/pipes');
assert.ok(dir.isDirectory()&&dir.uid===process.getuid()&&(dir.mode&0o077)===0);
const home='/home/node/cut106';
mkdirSync(home,{mode:0o700});
let timer;
for(const pass of ['deploy','recover']){
 const listener=createServer();
 listener.listen('/pipes/'+pass+'.sock');
 const [socket]=await once(listener,'connection');
 listener.close();
 timer??=setTimeout(()=>process.exit(1),380000);
 const child=spawn(process.execPath,['/qa/cut106-child.mjs',pass,home],{
  stdio:['pipe','pipe','inherit'],timeout:210000});
 const stopped=once(child,'close');
 const stop=()=>{if(child.exitCode===null&&child.signalCode===null)child.kill()};
 child.stdin.on('error',()=>{});
 socket.on('error',stop);
 socket.once('end',stop);
 socket.pipe(child.stdin);
 child.stdout.pipe(socket,{end:false});
 const [code]=await stopped;
 socket.end('EXIT '+code+'\n');
 assert.equal(code,pass==='deploy'?73:0);
}
clearTimeout(timer);
console.log('Cut trial processes completed');
