// Loopback TLS proxy with a fixed synthetic upstream identity. No external IdP.
const {chromium}=require('playwright');
const {spawn,execFileSync}=require('node:child_process');
const fs=require('node:fs'),os=require('node:os'),http=require('node:http'),https=require('node:https');
const {randomBytes}=require('node:crypto');
const {once}=require('node:events');
const assert=require('node:assert/strict');
const token=()=>randomBytes(32).toString('hex');
(async()=>{
  const dir=fs.mkdtempSync(os.tmpdir()+'/studio-ui-');
  let browser,child,proxy;
  try{
    execFileSync('openssl',['req','-new','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-out',dir+'/cert','-keyout',dir+'/key'],{stdio:'ignore'});
    const probe=http.createServer();
    probe.listen(0,'127.0.0.1');await once(probe,'listening');
    const port=probe.address().port;
    await new Promise(ok=>probe.close(ok));
    const secret=token();
    proxy=https.createServer({cert:fs.readFileSync(dir+'/cert'),key:fs.readFileSync(dir+'/key')},(req,res)=>{
      const upstream=http.request({hostname:'127.0.0.1',port,method:req.method,path:req.url,
        headers:{...req.headers,'x-studio-user':'auditor.test','x-studio-proxy-secret':secret}},r=>{
        res.writeHead(r.statusCode,r.headers);r.pipe(res);
      });
      upstream.on('error',()=>{res.writeHead(502);res.end()});
      req.pipe(upstream);
    });
    proxy.listen(0,'127.0.0.1');await once(proxy,'listening');
    const origin='https://127.0.0.1:'+proxy.address().port;
    fs.writeFileSync(dir+'/auth',JSON.stringify({mode:'proxy',origin,proxySecretFile:dir+'/proxy',
      accounts:{'auditor.test':{role:'auditor'},'admin.test':{role:'admin'}}}));
    fs.writeFileSync(dir+'/proxy',secret);fs.writeFileSync(dir+'/seal',token());
    child=spawn(process.execPath,['server.mjs'],{env:{PORT:String(port),STUDIO_DATA:dir,STUDIO_AUTH_FILE:dir+'/auth',AUDIT_KEY_FILE:dir+'/seal'},stdio:['ignore','pipe','inherit']});
    await Promise.race([once(child.stdout,'data'),once(child,'exit').then(()=>{throw Error('Studio failed to start')})]);
    browser=await chromium.launch(process.env.CHROMIUM_PATH?{executablePath:process.env.CHROMIUM_PATH}:{});
    const p=await browser.newPage({ignoreHTTPSErrors:true,viewport:{width:390,height:844}});
    const errors=[];p.on('pageerror',e=>errors.push(e.message));
    p.setDefaultTimeout(6000);
    await p.goto(origin);
    await p.click('#access');
    assert(await p.isHidden('#token'));
    await p.getByRole('button',{name:'Continue with SSO'}).click();
    await p.waitForSelector('#openReports');
    assert(await p.isHidden('#veStart'));
    assert.equal(await p.evaluate(()=>document.cookie),'');
    await p.click('#openReports');
    await p.getByText(/Integrity verified/).waitFor();
    await p.fill('#auditActor','auditor.test');await p.click('#auditFilter');
    await p.waitForSelector('#auditRows tr');
    for(const kind of ['Json','Csv']){
      const [d]=await Promise.all([p.waitForEvent('download'),p.click('#audit'+kind)]);
      const data=fs.readFileSync(await d.path(),'utf8');
      assert(data.includes('auditor.test')&&!data.includes(secret));
      if(kind==='Json')assert(JSON.parse(data).head.tag.length===64);
    }
    await p.click('#auditClose');
    await p.setViewportSize({width:1280,height:860});
    await p.click('#access');await p.getByRole('button',{name:'Sign in',exact:true}).waitFor();
    assert(await p.isHidden('#openReports'));assert.equal(await p.locator('#auditRows tr').count(),0);
    assert.deepEqual(errors,[]);
    console.log('HTTPS proxy, SSO, role restrictions, filters, both downloads and logout passed');
  }finally{
    await browser?.close();proxy?.close();if(child&&child.exitCode===null){child.kill();await once(child,'exit')}
    fs.rmSync(dir,{recursive:true,force:true});
  }
})().catch(e=>{console.error(e);process.exitCode=1});
