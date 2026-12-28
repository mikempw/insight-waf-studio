// Private owner of a single installation's database and Temporal Server.
// IPC disconnect also fires when the controller is killed without cleanup.
import {startPostgres} from './postgres.mjs';
import {startTemporal} from './temporal.mjs';
import {DatabaseSync} from 'node:sqlite';
import {join} from 'node:path';
if(!process.send)throw Error('Start the Studio controller');
process.umask(0o077);
const home=process.cwd();
const lease=new DatabaseSync(join(home,'service-lock.sqlite'));
lease.exec('PRAGMA busy_timeout=20000;BEGIN EXCLUSIVE');
let pg,server,stopping=false,booting=true,failed=false;
let finish;
const done=new Promise(resolve=>{finish=resolve});
function stop(error=false){
 if(stopping)return;
 failed=error;
 stopping=true;
 finish();
}
process.once('disconnect',()=>stop());
process.once('SIGTERM',()=>stop());
process.once('SIGINT',()=>stop());
try{
 if(!process.connected)stop();
 if(!stopping){
  pg=await startPostgres(home);
  pg.exited.then(()=>stop(true),()=>stop(true));
 }
 if(!stopping){
  server=await startTemporal(home,pg);
  server.exited.then(()=>stop(true),()=>stop(true));
 }
 if(!stopping&&process.connected){
  process.send({port:server.port});
  booting=false;
  await done;
 }
}catch(error){
 // Never relay logs, connection strings, process arguments or certificate material.
 if(process.connected)process.send({error:pg?'SERVER':'DATABASE'});
 stop(true);
}finally{
 try{await server?.close()}catch{failed=true}
 try{await pg?.close()}catch{failed=true}
 lease.close();
 process.exit(failed||booting?1:0);
}
