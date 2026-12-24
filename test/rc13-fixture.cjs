// Browser -> actual Studio API and TLS client -> disposable BIG-IP fixture.
// Only this process redirects the test-net address to loopback.

const {execFileSync}=require('node:child_process');
const {once}=require('node:events');
const fs=require('node:fs'),os=require('node:os'),http=require('node:http');
const https=require('node:https'),tls=require('node:tls');

const assert=require('node:assert/strict');

(async()=>{
  const dir=fs.mkdtempSync(os.tmpdir()+'/studio-rc13-'),token=(await once(process.stdin,'data'))[0].toString().trim();
  assert.match(token,/^[a-f0-9]{64}$/);
  let server,device;
  const original=https.request,connect=tls.connect,listen=http.Server.prototype.listen;
  const errors=[];
  try{
    fs.writeFileSync(dir+'/token',token);
    execFileSync('openssl',['req','-x509','-nodes','-newkey','rsa:2048','-days','1','-subj','/CN=localhost.localdomain',
      '-keyout',dir+'/key','-out',dir+'/cert'],{stdio:'ignore'});
    const host='192.0.2.52';
    device=https.createServer({key:fs.readFileSync(dir+'/key'),cert:fs.readFileSync(dir+'/cert')},async(req,res)=>{
      const reply=data=>res.end(JSON.stringify(data));
      const stats=entries=>reply({entries:{local:{nestedStats:{entries}}}});
      req.resume();
      const path=req.url;
      assert.equal(req.headers['x-f5-auth-token'],'fixture-token');
      if(req.method==='GET'){
        if(path.endsWith('/sys/version'))return stats({Version:{description:'17.5.1.6'},Build:{description:'0.0.25'}});
        if(path.endsWith('/cm/failover-status'))return stats({status:{description:'ACTIVE'},color:{description:'green'}});
        if(path.endsWith('/cm/sync-status'))return stats({status:{description:'Standalone'},mode:{description:'standalone'}});
        if(path.endsWith('/cm/device-group'))return reply({items:[{type:'sync-only',autoSync:'enabled'}]});
        if(path.startsWith('/mgmt/tm/cm/device?'))return reply({items:[{selfDevice:'true'}],totalItems:1});
        if(path.startsWith('/mgmt/tm/asm/policies?'))return reply({items:[],totalItems:0});
      }
      errors.push(req.method+' '+path);res.writeHead(400);res.end();
    });
    device.listen(0,'127.0.0.1');await once(device,'listening');
    const endpoint={hostname:'127.0.0.1',port:device.address().port};
    tls.connect=(options,...args)=>options.host===host&&options.rejectUnauthorized===false?
      connect({...options,host:endpoint.hostname,port:endpoint.port},...args):connect(options,...args);
    https.request=(options,...args)=>{
      assert.equal(options.hostname,host);assert.equal(options.rejectUnauthorized,true);
      assert.equal(typeof options.checkServerIdentity,'function');
      return original({...options,...endpoint},...args);
    };
    const probe=http.createServer().listen(0,'127.0.0.1');await once(probe,'listening');
    const port=probe.address().port;await new Promise(done=>probe.close(done));
    for(const key of ['INVENTORY','MANAGEMENT_FILE','STUDIO_AUTH_FILE','AUDIT_KEY_FILE','REPLAY_CONTROLLER','POLICY_SCHEMA_FILE','ALLOW_NVD_SYNC'])delete process.env[key];
    Object.assign(process.env,{PORT:String(port),BIND:'127.0.0.1',STUDIO_DATA:dir,TOKEN_FILE:dir+'/token',ALLOW_INACTIVE_CREATE:'yes',ALLOW_INACTIVE_UPDATE:'yes',REQUIRE_SANDBOX_PASS:'yes'});
    http.Server.prototype.listen=function(...args){server=this;return listen.apply(this,args)};
    await import('../server.mjs');if(!server.listening)await once(server,'listening');
    http.Server.prototype.listen=listen;
    console.log('FIXTURE_READY '+port);
    await once(process.stdin,'end');
    assert.deepEqual(errors,[]);
    if(fs.existsSync(dir+'/studio.json'))assert(!fs.readFileSync(dir+'/studio.json','utf8').includes('fixture-token'));
  }finally{
    https.request=original;tls.connect=connect;http.Server.prototype.listen=listen;
    server?.close();device?.close();fs.rmSync(dir,{recursive:true,force:true});
  }
})().catch(e=>{console.error(e);process.exitCode=1});
