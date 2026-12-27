// An IPC guardian also sees a hard controller exit. Stop only the process
// that this guardian created. No attached shell or inherited secrets.
import {spawn} from 'node:child_process';
import {createServer} from 'node:net';
import {once} from 'node:events';
import {join} from 'node:path';
import {binary,verifyBinary} from './binary.mjs';
if(!process.send)throw Error('Start the Studio controller');
verifyBinary();
const socket=createServer().listen(0,'127.0.0.1');
await once(socket,'listening');
const port=socket.address().port;
await new Promise(resolve=>socket.close(resolve));
if(!process.connected)process.exit(0);
const child=spawn(binary,['server','start-dev','--headless','--ip','127.0.0.1','--port',String(port),
 '--db-filename',join(process.cwd(),'temporal.sqlite'),'--log-level','error'],
 {stdio:'ignore',windowsHide:true});
child.on('error',()=>process.exit(1));
child.on('exit',()=>process.exit(0));
function stop(){
 child.kill();
 setTimeout(()=>child.kill('SIGKILL'),4000).unref();
}
process.on('disconnect',stop);
process.on('SIGINT',stop);
process.on('SIGTERM',stop);
process.send(port);
