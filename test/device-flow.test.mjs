// Exercise the actual HTTP application against a loopback HTTPS BIG-IP fixture.
// Redirect just this test process's appliance connection to the random fixture port.
import {DatabaseSync} from 'node:sqlite';
import ready from './readiness.cjs';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import tls from 'node:tls';
import https from 'node:https';
import http from 'node:http';
import {once} from 'node:events';
import {execFileSync} from 'node:child_process';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {existsSync,mkdtempSync,readFileSync,rmSync,writeFileSync} from 'node:fs';
import {sha} from '../fleet.mjs';
import {randomBytes,X509Certificate} from 'node:crypto';

test('Studio login, trusted HTTPS device login, list, inline export, reconnect and forget',async t=>{
  const dir=mkdtempSync(join(tmpdir(),'studio-test-'));
  const original=https.request,connect=tls.connect,origListen=http.Server.prototype.listen;
  let appliance,server;
  t.after(async()=>{
    https.request=original;tls.connect=connect;
    http.Server.prototype.listen=origListen;
    try{
      for(const listener of [server,appliance]){
        if(listener?.listening)await new Promise((ok,fail)=>listener.close(err=>err?fail(err):ok()));
      }
      // Unix can unlink an open file. Check writer ownership explicitly on
      // every platform, including after the deliberate audit failure below.
      if(server){
        const writer=new DatabaseSync(join(dir,'writer.sqlite'));
        try{writer.exec('BEGIN EXCLUSIVE; ROLLBACK')}finally{writer.close()}
      }
    }finally{rmSync(dir,{recursive:true,force:true,maxRetries:3})}
  });
  const bundled=process.platform==='win32'&&process.env.ProgramFiles&&join(process.env.ProgramFiles,'Git','usr','bin','openssl.exe');
  const openssl=bundled&&existsSync(bundled)?bundled:'openssl';
  const key=join(dir,'key.pem'),cert=join(dir,'cert.pem');
  const operator=randomBytes(24).toString('hex'),password=randomBytes(20).toString('hex');
  const deviceToken=randomBytes(24).toString('hex');
  execFileSync(openssl,['req','-x509','-nodes','-newkey','rsa:2048','-days','1','-subj','/CN=lab.example.test',
    '-addext','subjectAltName=DNS:lab.example.test','-keyout',key,'-out',cert],{stdio:'ignore'});
  const ca=readFileSync(cert,'utf8');
  const xml=readFileSync('samples/portal.xml','utf8');
  const declarative=readFileSync('samples/portal.json','utf8');
  let expired=false,pending=false,stops=0;
  const paths=[];
  appliance=https.createServer({cert:ca,key:readFileSync(key)},async (req,res)=>{
    let data='';
    for await(const c of req)data+=c;
    const body=data?JSON.parse(data):{};
    const reply=(status,obj)=>{res.writeHead(status,{'Content-Type':'application/json'});res.end(JSON.stringify(obj))};
    if(req.url==='/api/guided-preflight'&&req.headers.authorization==='Bearer '+operator+'-controller'){
      assert.equal(body.source_id,'A_b');assert.equal(body.raw,undefined);return reply(200,ready());
    }
    if(req.url==='/api/guided-emergency'&&req.headers.authorization==='Bearer '+operator+'-controller'){
      assert.equal(body.job,'e'.repeat(32));stops++;
      return reply(202,{queued:true});
    }
    if(req.url==='/api/status'&&req.headers.authorization==='Bearer '+operator+'-controller'){
      return reply(200,{mode:'live',production_applied:false,busy:pending,pending_job:pending?'e'.repeat(32):null,recovery_required:false,
        guided:{scope:'a'.repeat(64),ip:'192.0.2.8',port:443,source:'/Common/app',sandbox:'/Common/ve',
        ve:'ve.test',routes:['shop.test|/catalog'],sample:1}});
    }
    paths.push([req.method,req.url]);
    if(req.url==='/mgmt/shared/authn/login' && req.method==='POST'){
      if(body.username!=='reader'||body.password!==password||body.loginProviderName!=='tmos')return reply(401,{});
      return reply(200,{token:{token:deviceToken,timeout:1200}});
    }
    if(expired||req.headers['x-f5-auth-token']!==deviceToken)return reply(401,{});
    const stats=entries=>reply(200,{entries:{local:{nestedStats:{entries}}}});
    if(req.url==='/mgmt/tm/sys/version')return stats({Version:{description:'17.1.0'},Build:{description:'1'}});
    if(req.url==='/mgmt/tm/cm/failover-status')return stats({status:{description:'ACTIVE'},color:{description:'green'}});
    if(req.url==='/mgmt/tm/cm/sync-status')return stats({status:{description:'In Sync'},mode:{description:'high-availability'}});
    if(req.url==='/mgmt/tm/cm/device-group')return reply(200,{items:[{type:'sync-failover',autoSync:'disabled',name:password}]});
    if(req.url==='/mgmt/tm/asm/policies/A_b')
      return reply(200,{id:'A_b',name:'portal',active:true,generation:1,isModified:false,enforcementMode:'transparent'});
    if(req.url==='/mgmt/tm/asm/signatures?$top=100&$skip=0')
      return reply(200,{items:[{id:'sig',signatureId:200000001,revision:'3',references:['CVE-2025-12345'],description:password}],totalItems:1});
    if(req.url==='/mgmt/tm/asm/policies/A_b/signatures?$top=100&$skip=0')
      return reply(200,{items:[{enabled:false,performStaging:true,signatureReference:{link:'https://localhost/mgmt/tm/asm/signatures/sig?ver=17.1'}}],totalItems:1});
    if(req.url.startsWith('/mgmt/tm/asm/policies?') && req.method==='GET')
      return reply(200,{items:[{id:'A_b',partition:'Common',name:'portal',enforcementMode:'transparent'}]});
    if(req.url==='/mgmt/tm/asm/tasks/export-policy' && body.inline && body.format==='json' &&
       body.policyReference.link.endsWith('/policies/A_b'))return reply(200,{status:'COMPLETED',id:'json-task',file:declarative});
    if(req.url==='/mgmt/tm/asm/tasks/export-policy' && body.inline && body.format==='xml' &&
       body.policyReference.link.endsWith('/policies/A_b'))return reply(202,{status:'NEW',id:'task_1'});
    if(req.url==='/mgmt/tm/asm/tasks/export-policy/task_1' && req.method==='GET')
      return reply(200,{id:'task_1',status:'COMPLETED',result:{file:Buffer.from(xml).toString('base64'),isBase64:true}});
    reply(400,{});
  });
  appliance.listen(0,'127.0.0.1');await once(appliance,'listening');
  tls.connect=(options,...args)=>{
    if(options.host==='192.0.2.8'&&options.rejectUnauthorized===false){
      assert.equal(options.port,443);
      return connect({...options,host:'127.0.0.1',port:appliance.address().port},...args);
    }
    return connect(options,...args);
  };
  https.request=(opts,...rest)=>{
    if(opts instanceof URL){
      assert.equal(opts.hostname,'localhost');
      const [params,cb]=rest;
      return original({...params,hostname:'127.0.0.1',port:appliance.address().port,servername:'lab.example.test'},cb);
    }
    if(opts.hostname==='192.0.2.8'){
      assert.equal(opts.rejectUnauthorized,true);
      assert.equal(opts.ca.trim(),ca.trim());
      assert.equal(typeof opts.checkServerIdentity,'function');
      return original({...opts,hostname:'127.0.0.1',port:appliance.address().port},...rest);
    }
    assert.equal(opts.hostname,'lab.example.test');
    assert.equal(opts.port,443);
    assert.equal(opts.rejectUnauthorized,true);
    opts.lookup('lab.example.test',{},(_,ip)=>assert.equal(ip,'192.0.2.8'));
    return original({...opts,port:appliance.address().port,lookup:(_,options,done)=>done(null,'127.0.0.1',4)},...rest);
  };
  const probe=http.createServer().listen(0,'127.0.0.1');await once(probe,'listening');
  const port=probe.address().port;probe.close();await once(probe,'close');
  http.Server.prototype.listen=function(...args){server=this;return origListen.apply(this,args)};
  const secret=join(dir,'operator.token');writeFileSync(secret,operator);
  const replayToken=join(dir,'replay.token');writeFileSync(replayToken,operator+'-controller');
  Object.assign(process.env,{REPLAY_TOKEN_FILE:replayToken,REPLAY_CA_FILE:cert,REPLAY_CONTROLLER:'https://localhost',ALLOW_GUIDED_REPLAY:'yes',STUDIO_DATA:dir,TOKEN_FILE:secret,INVENTORY:'',BIND:'127.0.0.1',PORT:String(port)});
  await import('../server.mjs');
  if(!server.listening)await once(server,'listening');
  const base='http://127.0.0.1:'+port;
  let session='';
  async function api(path,body={},status=200){
    const res=await fetch(base+'/api/'+path,{method:'POST',headers:{'Content-Type':'application/json',Origin:base,
      ...(path==='session'?{Authorization:'Bearer '+operator}:{'X-Studio-Session':session})},body:JSON.stringify(body)});
    const data=await res.json();
    assert.equal(res.status,status,path+' '+(data.error||''));
    for(const sensitive of [password,deviceToken,operator])assert(!JSON.stringify(data).includes(sensitive));
    return data;
  }
  await api('bigip/devices',{},401);
  session=(await api('session')).session;
  const details={host:'192.0.2.8',tlsName:'lab.example.test',user:'reader',password};
  const host=details.host,tlsName=details.tlsName;
  await api('bigip/probe',details,400);
  assert.equal((await api('bigip/probe',{host,tlsName,ca})).certificate.trusted,true);
  const wrong=await api('bigip/probe',{host,ca});
  assert.equal(wrong.certificate.trusted,false);
  assert(!wrong.ticket);
  const blocked=await api('bigip/connect',details,400);
  assert.match(blocked.error,/Certificate/);assert.equal(blocked.step,'tls');
  assert.equal(paths.length,0);
  const denied=await api('bigip/connect',{...details,ca,password:'bad'},400);
  assert.match(denied.error,/sign-in failed/);assert.equal(denied.step,'auth');
  assert.equal((await api('bigip/connect',{host,tlsName,ca,token:'invalid'},400)).step,'auth');
  const {id,rows}=await api('bigip/connect',{...details,ca});
  assert.equal(rows[0].name,'portal');
  assert.equal((await api('state')).allowCreate,false);
  for(const op of ['create-preview','create-inactive'])
    assert.match((await api('bigip/'+op,{id},400)).error,/disabled/);
  const preview=(await api('bigip/compatibility',{id})).summary;
  assert.equal(preview.state,'In Sync');assert.equal(preview.role,'ACTIVE');assert.equal(preview.standalone,false);
  assert(!/portal|192\.0\.2|lab\.example/.test(JSON.stringify(preview)));
  assert.equal((await api('bigip/devices')).sources[0].connected,true);
  assert.equal((await api('bigip/export',{id,policy:'A_b',format:'xml'})).raw,xml);
  const status=()=>api('sandbox/guided-status',{original:sha(declarative)});
  assert.equal((await status()).connected,false);
  assert.equal((await api('bigip/export',{id,policy:'A_b',format:'json'})).raw,declarative);
  assert.equal((await status()).connected,true);
  const input={id,policy:'A_b',original:sha(declarative),application:'orders',deployment:'blue'};
  await api('bigip/coverage',input,400);
  const cve='CVE-2025-12345';
  await api('cve/scan',{application:'orders',deployment:'blue',scanId:'first',scannedAt:'2025-02-01T00:00:00Z',
    findings:[{component:'demo',version:'1',status:'affected',cve}]});
  const previous=(await api('cve/status')).mappingDigest;
  const mappings=[{signatureId:200000002,cve,source:'https://my.f5.com/manage/s/article/K123',reviewedAt:'2025-01-01'}];
  await api('cve/mappings',{version:1,mappings,previous});
  await api('cve/mappings',{clear:true,previous},400);
  await api('bigip/coverage',{...input,reviewDigest:'outdated'},400);
  input.reviewDigest=(await api('cve/status')).reviewDigest;
  const result=await api('bigip/coverage',input);
  assert.equal(result.count,2);
  assert.equal(result.matches.find(x=>x.source==='device').rule.enabled,false);
  assert.equal(result.matches.find(x=>x.source!=='device').installed,null);
  const dashboard=await api('cve/status');
  assert.equal(dashboard.rows[0].status,'open');
  await api('cve/mappings',{clear:true,previous:dashboard.mappingDigest});
  assert.equal((await api('cve/status')).mappings.length,0);
  await api('bigip/coverage',{...input,deployment:'other'},400);
  const review=await api('sandbox/guided-review',{original:sha(declarative),raw:declarative,route:'shop.test|/catalog',capture_seconds:20,max_records:10,sample_percent:1});
  assert.equal(review.source,'/Common/app');
  const disk=readFileSync(join(dir,'studio.json'),'utf8');
  for(const privateText of [password,deviceToken,operator,session,'<policy','portal'])assert(!disk.includes(privateText));
  assert(!(await api('state')).devices.some(x=>x.id===id));
  expired=true;
  assert.match((await api('bigip/list',{id},400)).error,/expired/);
  assert.equal((await api('bigip/devices')).sources[0].connected,false);
  assert.equal((await status()).connected,false);
  expired=false;
  await api('bigip/connect',{id,token:deviceToken});
  await api('logout');await api('bigip/devices',{},401);
  session=(await api('session')).session;
  assert.equal((await api('bigip/devices')).sources[0].connected,false);
  await api('bigip/forget',{id});
  assert.deepEqual((await api('bigip/devices')).sources,[]);
  // An IP with an untrusted certificate for a different DNS name.
  const before=paths.length;
  const inspect=async()=>{
    const {ticket,certificate,sources}=await api('bigip/probe',{host});
    assert.equal(certificate.address,host);
    assert(certificate.tcpMs>=0&&certificate.handshakeMs>=0);
    assert(ticket);assert(!certificate.trusted);assert.deepEqual(sources,[]);
    assert.equal(certificate.fingerprint,new X509Certificate(ca).fingerprint256);
    assert(!JSON.stringify(certificate).includes('BEGIN CERTIFICATE'));
    return {ticket,fingerprint:certificate.fingerprint};
  };
  const first=await inspect();
  await api('bigip/connect',{host,token:deviceToken,trust:{...first,fingerprint:'bad'}},400);
  await api('bigip/connect',{host,token:deviceToken,trust:first},400);
  const trust=await inspect();
  assert.equal(paths.length,before);
  const pinned=await api('bigip/connect',{host,user:'reader',password,trust});
  assert.equal(pinned.sources[0].fingerprint,trust.fingerprint);
  assert(!JSON.stringify(pinned).includes('BEGIN CERTIFICATE'));
  const saved={id:pinned.id};
  await api('bigip/disconnect',saved);
  assert.equal((await api('bigip/probe',saved)).certificate.trusted,true);
  await api('bigip/connect',{...saved,token:deviceToken});
  // Even a new certificate signed by the old trusted key must fail before any HTTP.
  const replacement=join(dir,'new.pem'),csr=join(dir,'new.csr');
  execFileSync(openssl,['req','-new','-key',key,'-subj','/CN=changed.test','-out',csr],{stdio:'ignore'});
  execFileSync(openssl,['x509','-req','-in',csr,'-CA',cert,'-CAkey',key,'-set_serial','2','-days','1','-out',replacement],{stdio:'ignore'});
  appliance.setSecureContext({cert:readFileSync(replacement),key:readFileSync(key)});
  const count=paths.length;
  const rotated=await api('bigip/probe',saved);
  assert(!rotated.certificate.trusted&&!rotated.ticket);
  assert.match(rotated.certificate.reason,/fingerprint/);
  assert.match((await api('bigip/list',saved,400)).error,/fingerprint/);
  assert.equal((await api('bigip/devices')).sources[0].connected,false);
  const changed=await api('bigip/connect',{...saved,user:'reader',password},400);
  assert.equal(changed.step,'tls');assert.match(changed.error,/fingerprint/);
  await api('bigip/connect',{...saved,token:deviceToken,trust},400);
  assert.equal(paths.length,count);
  appliance.setSecureContext({cert:ca,key:readFileSync(key)});
  // Simulate an out-of-process audit edit during an active job.
  pending=true;
  const db=new DatabaseSync(join(dir,'audit.sqlite'));
  try{db.exec("UPDATE events SET event='{}' WHERE seq=1")}finally{db.close()}
  assert.equal((await fetch(base+'/healthz')).status,503);
  assert.equal((await fetch(base+'/readyz')).status,200);
  await api('sandbox/guided-review',{},503);
  assert.equal(stops,0);
  assert.equal((await status()).pending,true);
  assert.equal((await api('sandbox/guided-emergency')).queued,true);
  assert.equal(stops,1);
  await api('logout');
  await api('sandbox/guided-emergency',{},503);
  assert.equal(stops,1);
  assert(paths.every(([verb,path])=>verb==='GET'||['/mgmt/shared/authn/login','/mgmt/tm/asm/tasks/export-policy'].includes(path)));
});
