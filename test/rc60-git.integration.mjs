import test from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync,execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {createServer} from 'node:https';
import {once} from 'node:events';
import {mkdtempSync,rmSync,readFileSync,writeFileSync,mkdirSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';

const cli=fileURLToPath(new URL('../customer-git.mjs',import.meta.url));
const exec=promisify(execFile);

// No inherited proxies, Git URL rewrites, credential helpers, identities or trust settings.
test('publish a single isolated receipt to a loopback TLS Git backend, reject replay and remote drift',
 {timeout:60000},async t=>{
 const root=mkdtempSync(join(tmpdir(),'studio-git-tls-'));
 const cwd=join(root,'work'),bare=join(root,'team','config.git');
 const env={PATH:'/usr/bin:/bin',HOME:root,LANG:'C',GIT_CONFIG_NOSYSTEM:'1',
  GIT_CONFIG_GLOBAL:'/dev/null',GIT_TERMINAL_PROMPT:'0',GIT_ALLOW_PROTOCOL:'https',
  GIT_SSL_CAINFO:join(root,'ca.pem'),NO_PROXY:'127.0.0.1'};
 const run=(cmd,args,opts={})=>execFileSync(cmd,args,{cwd:root,env,timeout:10000,
  stdio:['pipe','pipe','pipe'],encoding:'utf8',...opts}).trim();
 const git=(...args)=>run('git',args,{cwd});
 const remote=(...args)=>run('git',['--git-dir',bare,...args]);
 const invoke=async(action,plan,...args)=>{
  const result=await exec(process.execPath,[cli,action,plan,...args],{cwd,env,timeout:20000});
  return JSON.parse(result.stdout);
 };
 t.after(()=>rmSync(root,{recursive:true,force:true}));
 mkdirSync(cwd);mkdirSync(join(root,'team'));
 run('git',['init','--bare','-q','-b','main',bare]);
 remote('config','http.receivepack','true');
 git('init','-q','-b','main');
 git('config','user.name','Receipt Fixture');
 git('config','user.email','fixture@example.invalid');
 git('commit','--allow-empty','-qm','base');
 const ssl=(...args)=>run('openssl',args);
 ssl('req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=Disposable Studio test CA',
  '-addext','basicConstraints=critical,CA:TRUE','-keyout','ca.key','-out','ca.pem');
 ssl('req','-newkey','rsa:2048','-nodes','-subj','/CN=127.0.0.1','-keyout','server.key','-out','server.csr');
 writeFileSync(join(root,'server.ext'),'subjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n');
 ssl('x509','-req','-in','server.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial','-days','1',
   '-extfile','server.ext','-out','server.pem');
 const requests=[];
 let concurrentPublish;
 const server=createServer({key:readFileSync(join(root,'server.key')),cert:readFileSync(join(root,'server.pem'))},
  async(req,res)=>{
   try{
    const [path,query='']=req.url.split('?');
    assert.match(path,/^\/team\/config\.git\/(info\/refs|git-receive-pack|git-upload-pack)$/);
    const chunks=[];
    for await(const c of req)chunks.push(c);
    const body=Buffer.concat(chunks);
    requests.push([req.method,path]);
    if(query==='service=git-receive-pack'&&concurrentPublish){
     concurrentPublish();
     concurrentPublish=undefined;
    }
    const reply=execFileSync('git',['http-backend'],{cwd:root,env:{...env,GIT_PROJECT_ROOT:root,
      GIT_HTTP_EXPORT_ALL:'1',REQUEST_METHOD:req.method,PATH_INFO:path,QUERY_STRING:query,
      CONTENT_TYPE:req.headers['content-type']||'',CONTENT_LENGTH:String(body.length),
      REMOTE_ADDR:'127.0.0.1'},input:body,timeout:5000});
    const split=reply.indexOf('\r\n\r\n');
    assert.ok(split>0);
    for(const header of reply.subarray(0,split).toString().split('\r\n')){
     const i=header.indexOf(':');
     const name=header.slice(0,i),value=header.slice(i+1).trim();
     if(name==='Status')res.statusCode=parseInt(value,10);
     else res.setHeader(name,value);
    }
    res.end(reply.subarray(split+4));
   }catch{res.writeHead(500);res.end()}
  });
 server.listen(0,'127.0.0.1');
 await once(server,'listening');
 t.after(()=>{server.close();server.closeAllConnections()});
 const url='https://127.0.0.1:'+server.address().port+'/team/config.git';
 git('remote','add','origin',url);
 await exec('git',['push','-q','origin','main'],{cwd,env,timeout:10000});
 const plan=join(root,'plan.json');
 const input={schema:'studio/change-plan-v2',rollbackRequired:true,repository:{provider:'Other Git',url,
   branch:'main',directory:'plans',approval:'Two reviewers',authentication:'Credential helper'},
   privateKey:'fixture-key',password:'fixture-secret',deviceExport:'fixture-export'};
 writeFileSync(plan,JSON.stringify(input));
 writeFileSync(join(cwd,'unrelated'),'fixture-unrelated');git('add','unrelated');
 const localOnly=git('rev-parse',':unrelated');
 const count=requests.length;
 const {base}=await invoke('inspect',plan);
 const {head,id,digest}=await invoke('commit',plan,base);
 await invoke('verify',plan,base,id);
 assert.equal(requests.length,count);
 const published=await invoke('publish',plan,base,id);
 assert.equal(published.id,id);
 assert.equal(remote('rev-parse','refs/heads/main'),base);
 assert.equal(remote('rev-parse','refs/heads/'+head),id);
 assert.equal(remote('ls-tree','-r','--name-only',id),'plans/receipt.json');
 assert.deepEqual(JSON.parse(remote('show',id+':plans/receipt.json')),
  {schema:'studio/receipt-v1',digest,approval:'Two reviewers',rollbackReference:base,deploymentEnabled:false});
 assert.throws(()=>remote('cat-file','-e',localOnly));
 assert.equal(git('diff','--cached','--name-only'),'unrelated');
 const posts=()=>requests.filter(([m,p])=>m==='POST'&&p.endsWith('/git-receive-pack')).length;
 assert.equal(posts(),2);
 await assert.rejects(invoke('publish',plan,base,id),/already exists/);
 // Simulate a second publisher creating the same exact ref between
 // ls-remote and receive-pack. Git would normally report an up-to-date push.
 remote('update-ref','-d','refs/heads/'+head,id);
 concurrentPublish=()=>remote('update-ref','refs/heads/'+head,id);
 await assert.rejects(invoke('publish',plan,base,id),/New branch creation unconfirmed/);
 assert.equal(concurrentPublish,undefined);
 writeFileSync(plan,JSON.stringify({...input,sequence:2}));
 const second=await invoke('commit',plan,base);
 remote('update-ref','refs/heads/main',id,base);
 await assert.rejects(invoke('publish',plan,base,second.id),/Remote changed/);
 assert.equal(posts(),2);
 assert.throws(()=>remote('rev-parse','--verify','refs/heads/'+second.head));
 assert.equal(remote('rev-parse','refs/heads/'+head),id);
});
