// Local, single-controller Temporal Server. The remote integration uses
// separate operator-provided credentials one directory above this one.
import {spawn,execFile} from 'node:child_process';
import {randomBytes,randomInt,createHmac} from 'node:crypto';
import {once} from 'node:events';
import {readFileSync,unlinkSync} from 'node:fs';
import {createServer} from 'node:net';
import {join} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import {promisify} from 'node:util';
import forge from 'node-forge';
import pgDriver from 'pg';
import {Connection} from '@temporalio/client';
import {privatePaths,present,writePrivate} from '../lib/controller-store.mjs';
import {binary,sqlBinary,verifyBinary} from './binary.mjs';

const host='127.0.0.1',role='studio_temporal';
const environment=()=>process.platform==='win32'?{SystemRoot:process.env.SystemRoot}:{};
const files=['ca.pem','server.pem','server.key','client.pem','client.key'];
function certificates(dir){
 const fresh=!present(dir);
 privatePaths(dir,[],fresh);
 if(fresh){
  const {pki,md}=forge;
  const issue=(name,ca)=>{
   const keys=pki.rsa.generateKeyPair(2048),cert=pki.createCertificate();
   cert.publicKey=keys.publicKey;
   cert.serialNumber='01'+randomBytes(16).toString('hex');
   cert.validity.notBefore=new Date(Date.now()-300000);
   cert.validity.notAfter=new Date(Date.now()+5*365*86400000);
   cert.setSubject([{name:'commonName',value:name}]);
   cert.setIssuer((ca?.cert??cert).subject.attributes);
   const extensions=[{name:'basicConstraints',critical:true,cA:!ca},
    {name:'keyUsage',critical:true,digitalSignature:true,keyCertSign:!ca,keyEncipherment:!!ca}];
   if(ca)extensions.push({name:'extKeyUsage',clientAuth:true,serverAuth:name==='localhost'});
   if(name==='localhost')extensions.push({name:'subjectAltName',altNames:[{type:2,value:name},{type:7,ip:host}]});
   cert.setExtensions(extensions);
   cert.sign((ca?.keys??keys).privateKey,md.sha256.create());
   return {keys,cert};
  };
  // The issuer private key never leaves memory. Only the two local leaf
  // identities can present certificates accepted by this installation.
  const ca=issue('Studio Temporal CA');
  writePrivate(join(dir,'ca.pem'),pki.certificateToPem(ca.cert));
  for(const [file,name] of [['server','localhost'],['client','Studio Temporal client']]){
   const {cert,keys}=issue(name,ca);
   writePrivate(join(dir,file+'.pem'),pki.certificateToPem(cert));
   writePrivate(join(dir,file+'.key'),pki.privateKeyToPem(keys.privateKey));
  }
 }
 privatePaths(dir,files);
}

async function withDb(auth,database,fn){
 const client=new pgDriver.Client({...auth,database,host,ssl:false,connectionTimeoutMillis:5000,query_timeout:10000});
 client.on('error',()=>{});
 try{await client.connect();return await fn(client)}
 finally{await client.end()}
}
async function schema(dir,{port,user,password}){
 // A distinct, non-superuser database owner. Neither the server nor the SQL
 // tool receives PostgreSQL administrator credentials.
 const auth={port,user:role,password:createHmac('sha256',password).update('studio.temporal.v1').digest('hex')};
 // Release versions from temporalio/temporal v1.33.0 schema/postgresql/v12/version.go.
 const stores=[['temporal','temporal','1.19'],['temporal_visibility','visibility','1.15']];
 await withDb({port,user,password},'postgres',async admin=>{
  const owner=await admin.query('SELECT rolsuper,rolcreatedb,rolcreaterole,rolreplication FROM pg_roles WHERE rolname=$1',[role]);
  if(!owner.rowCount)await admin.query("CREATE ROLE "+role+" LOGIN PASSWORD '"+auth.password+"'");
  else if(Object.values(owner.rows[0]).some(Boolean))throw Error('TEMPORAL_ROLE');
  for(const [name] of stores){
   const db=await admin.query('SELECT pg_get_userbyid(datdba) AS owner FROM pg_database WHERE datname=$1',[name]);
   if(!db.rowCount)await admin.query('CREATE DATABASE '+name+' OWNER '+role);
   else if(db.rows[0].owner!==role)throw Error('TEMPORAL_OWNER');
  }
 });
 for(const [name,source,version] of stores){
  await withDb(auth,name,async db=>{
   const tables=await db.query("SELECT tablename FROM pg_tables WHERE schemaname='public' LIMIT 1");
   if(!tables.rowCount){
    // Only initialize a fresh database. Never overwrite or silently migrate
    // a populated or partially applied schema.
    await promisify(execFile)(sqlBinary,['--plugin','postgres12','--endpoint',host,'--port',String(port),
     '--user',role,'--database',name,'setup-schema','--version',version,'--schema-name','postgresql/v12/'+source],
     {cwd:dir,windowsHide:true,timeout:20000,env:{...environment(),SQL_PASSWORD:auth.password}});
   }
   const result=await db.query('SELECT curr_version FROM schema_version WHERE version_partition=0 AND db_name=$1',[name]);
   if(result.rows[0]?.curr_version!==version)throw Error('TEMPORAL_VERSION');
  });
 }
 return auth;
}

async function configuration(auth){
 const sockets=[],services={};
 async function reserve(){
  // PostgreSQL stores membership.rpc_port as a signed SMALLINT. Default
  // ephemeral ports on both platforms can exceed that upper limit.
  for(let attempt=0;attempt<32;attempt++){
   const s=createServer();
   s.listen(randomInt(12000,32768),host);
   try{await once(s,'listening');sockets.push(s);return s.address().port}
   catch(e){if(!['EADDRINUSE','EACCES'].includes(e.code))throw e}
  }
  throw Error('TEMPORAL_PORT');
 }
 try{
  for(const service of ['frontend','matching','history','worker'])
   services[service]={rpc:{bindOnIP:host,grpcPort:await reserve(),membershipPort:await reserve()}};
  const store=databaseName=>({sql:{pluginName:'postgres12',databaseName,
   connectAddr:host+':'+auth.port,connectProtocol:'tcp',user:role,password:auth.password,
   maxConns:8,maxIdleConns:4,maxConnLifetime:'1h'}});
  const tls={server:{certFile:'server.pem',keyFile:'server.key',requireClientAuth:true,clientCaFiles:['ca.pem']},
   client:{serverName:'localhost',rootCaFiles:['ca.pem']}};
  const port=services.frontend.rpc.grpcPort;
  return {log:{stdout:true,level:'error'},services,
   persistence:{defaultStore:'primary',visibilityStore:'visibility',numHistoryShards:4,
    datastores:{primary:store('temporal'),visibility:store('temporal_visibility')}},
   global:{membership:{maxJoinDuration:'30s',broadcastAddress:host},tls:{frontend:tls,internode:tls}},
   clusterMetadata:{enableGlobalNamespace:false,failoverVersionIncrement:10,masterClusterName:'active',
    currentClusterName:'active',clusterInformation:{active:{enabled:true,initialFailoverVersion:1,
     rpcName:'frontend',rpcAddress:host+':'+port}}},
   dcRedirectionPolicy:{policy:'noop'}};
 }finally{await Promise.all(sockets.map(s=>new Promise(resolve=>s.close(resolve))))}
}

async function namespace(dir,port,alive){
 const read=file=>readFileSync(join(dir,file));
 const connection=Connection.lazy({address:host+':'+port,tls:{
  serverNameOverride:'localhost',serverRootCACertificate:read('ca.pem'),
  clientCertPair:{crt:read('client.pem'),key:read('client.key')}}});
 const service=connection.workflowService,namespace='default';
 const until=Date.now()+45000;
 try{
  while(alive()&&Date.now()<until){
   try{
    await connection.withDeadline(Date.now()+2500,async()=>{
     try{await service.describeNamespace({namespace})}
     catch(e){
      if(e.code!==5)throw e;
      await service.registerNamespace({namespace,workflowExecutionRetentionPeriod:{seconds:7*86400}});
      await service.describeNamespace({namespace});
     }
    });
    return;
   }catch(e){
    if(![4,5,6,14].includes(e.code))throw Error('TEMPORAL_NAMESPACE');
    await delay(250);
   }
  }
  throw Error('TEMPORAL_NOT_READY');
 }finally{await connection.close()}
}

export async function startTemporal(home,pg){
 verifyBinary();
 const dir=join(home,'temporal');
 certificates(dir);
 const auth=await schema(dir,pg).catch(()=>{throw Error('TEMPORAL_SCHEMA')});
 // v1.33.0 ringpop seeds from hosts that heartbeated in the last 20s.
 // A replacement on new local ports must not join a dead process's ring.
 // Wait out that window using database time, without editing membership.
 await withDb(auth,'temporal',async db=>{
  const outstanding=async()=>Number((await db.query(`
   SELECT GREATEST(0, CEIL(21000-1000*EXTRACT(EPOCH FROM
    ((clock_timestamp() AT TIME ZONE 'UTC')-max(last_heartbeat))))) AS ms FROM cluster_membership`)).rows[0].ms);
  const ms=await outstanding();
  if(!Number.isSafeInteger(ms)||ms>22000)throw Error('TEMPORAL_MEMBERSHIP');
  if(ms>0){await delay(ms);if(await outstanding()>0)throw Error('TEMPORAL_MEMBERSHIP')}
 });
 const config=await configuration(auth),port=config.services.frontend.rpc.grpcPort;
 // Temporal parses JSON as YAML. Use fixed relative names so a home path
 // cannot inject Go templates. Never place passwords in command arguments.
 const path=join(dir,'studio.yaml');
 if(present(path)){privatePaths(dir,['studio.yaml']);unlinkSync(path)}
 writePrivate(path,JSON.stringify(config));
 let alive=true;
 const child=spawn(binary,['--config-file','studio.yaml','start'],{
  cwd:dir,windowsHide:true,stdio:'ignore',env:{...environment(),TEMPORAL_VERSION_CHECK_DISABLED:'true'}});
 const exited=new Promise(resolve=>{
  child.once('error',()=>{alive=false});
  child.once('close',()=>{alive=false;resolve()});
 });
 async function close(){
  if(alive){
   child.kill();
   const timer=setTimeout(()=>child.kill('SIGKILL'),5000);
   try{await exited}finally{clearTimeout(timer)}
  }else await exited;
 }
 try{
  try{await namespace(dir,port,()=>alive)}
  finally{unlinkSync(path)}
  if(!alive)throw Error('TEMPORAL_STOPPED');
  return {port,close,exited};
 }catch{
  await close();
  throw Error('TEMPORAL_START');
 }
}
