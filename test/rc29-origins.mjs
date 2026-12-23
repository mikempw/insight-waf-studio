// Loopback-only infrastructure check. No BIG-IP endpoints, secrets or redirects.
import {execFileSync} from 'node:child_process';
import {mkdtempSync,readFileSync,rmSync} from 'node:fs';
import {once} from 'node:events';
import {randomUUID} from 'node:crypto';
import http from 'node:http';
import https from 'node:https';

const loopback='127.0.0.1';
function identity(name){
 const dir=mkdtempSync('/dev/shm/studio-origin-');
 try{
   execFileSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-days','1',
     '-subj','/CN='+name,'-addext','subjectAltName=DNS:'+name,
     '-keyout',dir+'/key','-out',dir+'/cert'],{timeout:10000,stdio:'ignore'});
   return {key:readFileSync(dir+'/key'),cert:readFileSync(dir+'/cert')};
 }finally{rmSync(dir,{recursive:true,force:true})}
}

export async function withOrigins(run){
 const servers=[];
 const origins=[];
 try{
   for(const id of ['blue','green']){
     const name=id+'.example.invalid';
     const tls=identity(name);
     let healthy=true;
     function handler(req,res){
       if(req.method!=='GET'||!['/health','/identity'].includes(req.url)){
         res.writeHead(404).end();
         return;
       }
       res.writeHead(healthy?200:503,{'content-type':'application/json','cache-control':'no-store'});
       res.end(JSON.stringify({id,healthy,nonce:req.headers['x-test-id'],tls:req.socket.getProtocol?.()??null}));
     }
     const plain=http.createServer(handler);
     const secure=https.createServer({...tls,minVersion:'TLSv1.2'},handler);
     tls.key.fill(0);
     for(const s of [plain,secure]){
       servers.push(s);
       s.listen(0,loopback);
       await once(s,'listening');
     }
     async function probe({encrypted=true,path='/health',servername=name,ca=tls.cert,version}={}){
       const nonce=randomUUID();
       const transport=encrypted?https:http;
       const port=(encrypted?secure:plain).address().port;
       const settings=encrypted?{servername,ca,rejectUnauthorized:true,minVersion:version??'TLSv1.2',maxVersion:version??'TLSv1.3'}:{};
       return new Promise((resolve,reject)=>{
         const req=transport.get({host:loopback,port,path,agent:false,headers:{'x-test-id':nonce},
             signal:AbortSignal.timeout(4000),...settings},res=>{
           let body='';
           res.setEncoding('utf8');
           res.on('data',piece=>{body+=piece});
           res.on('error',reject);
           res.on('end',()=>{
             try{
               const result=JSON.parse(body);
               if(result.nonce!==nonce||result.id!==id)throw Error('Backend response mismatch');
               resolve({...result,status:res.statusCode});
             }catch(error){reject(error)}
           });
         });
         req.on('error',reject);
       });
     }
     origins.push({probe,cert:tls.cert,setHealthy:value=>{healthy=value}});
   }
   return await run(origins);
 }finally{
   for(const s of servers){
     s.closeAllConnections();
     if(s.listening)await new Promise(resolve=>s.close(resolve));
   }
 }
}
