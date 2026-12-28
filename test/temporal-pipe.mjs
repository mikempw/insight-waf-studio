// Connect only to a pre-started, isolated test container. Never expose
// Docker control or an SSH socket to the worker.
import {connect} from 'node:net';
import {lstatSync} from 'node:fs';
import {join} from 'node:path';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
const [folder,phase]=process.argv.slice(2);
const dir=lstatSync(folder);
if(!dir.isDirectory()||dir.uid!==process.getuid()||(dir.mode&0o077)||!['deploy','recover'].includes(phase))throw Error('PRIVATE');
const socket=connect(join(folder,phase+'.sock'));
await once(socket,'connect');
const lines=createInterface({input:socket,crlfDelay:Infinity});
process.stdin.pipe(socket,{end:false});
let status;
for await(const line of lines){
 if(status!==undefined)throw Error('UNEXPECTED_OUTPUT');
 if(line.startsWith('EXIT '))status=Number(line.slice(5));
 else process.stdout.write(line+'\n');
}
process.stdin.unpipe(socket);
process.stdin.pause();
process.exitCode=[0,73].includes(status)?status:1;
