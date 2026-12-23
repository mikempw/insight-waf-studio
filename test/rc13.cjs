// Browser -> actual Studio API and TLS client -> disposable BIG-IP fixture.
// Only this process redirects the test-net address to loopback.
const {chromium}=require('playwright');
const {execFileSync}=require('node:child_process');
const {once}=require('node:events');
const fs=require('node:fs'),os=require('node:os'),http=require('node:http');
const https=require('node:https'),tls=require('node:tls');
const {randomBytes}=require('node:crypto');
const assert=require('node:assert/strict');

(async()=>{
  const dir=fs.mkdtempSync(os.tmpdir()+'/studio-rc13-'),token=randomBytes(32).toString('hex');
  let browser,server,device,upload,deployed,row,imports=0,expectedFilename;
  const original=https.request,connect=tls.connect,listen=http.Server.prototype.listen;
  const errors=[];
  try{
    fs.writeFileSync(dir+'/token',token);
    execFileSync('openssl',['req','-x509','-nodes','-newkey','rsa:2048','-days','1','-subj','/CN=localhost.localdomain',
      '-keyout',dir+'/key','-out',dir+'/cert'],{stdio:'ignore'});
    const host='192.0.2.52',name='stl-test-policy';
    device=https.createServer({key:fs.readFileSync(dir+'/key'),cert:fs.readFileSync(dir+'/cert')},async(req,res)=>{
      const reply=data=>res.end(JSON.stringify(data));
      const stats=entries=>reply({entries:{local:{nestedStats:{entries}}}});
      let data='';
      for await(const chunk of req)data+=chunk;
      const path=req.url;
      assert.equal(req.headers['x-f5-auth-token'],'fixture-token');
      if(req.method==='GET'){
        if(path.endsWith('/sys/version'))return stats({Version:{description:'17.5.1.6'},Build:{description:'0.0.25'}});
        if(path.endsWith('/cm/failover-status'))return stats({status:{description:'ACTIVE'},color:{description:'green'}});
        if(path.endsWith('/cm/sync-status'))return stats({status:{description:'Standalone'},mode:{description:'standalone'}});
        if(path.endsWith('/cm/device-group'))return reply({items:[{type:'sync-only',autoSync:'enabled'}]});
        if(path.startsWith('/mgmt/tm/cm/device?'))return reply({items:[{selfDevice:'true'}],totalItems:1});
        if(path.startsWith('/mgmt/tm/asm/policies?'))return reply({items:row?[row]:[],totalItems:row?1:0});
        if(path.endsWith('/policies/created'))return reply(row);
        if(path.endsWith('/import-policy/job')){
          deployed=upload;
          row={name,fullPath:'/Common/'+name,id:'created',partition:'Common',active:false,virtualServers:[],enforcementMode:deployed.policy.enforcementMode};
          return reply({status:'COMPLETED',id:'job',result:{policyReference:{link:'https://localhost/mgmt/tm/asm/policies/created'}}});
        }
      }else if(req.method==='POST'){
        if(path.startsWith('/mgmt/tm/asm/file-transfer/uploads/')){
          assert.equal(req.headers['content-type'],'application/octet-stream');
          const n=Buffer.byteLength(data);
          assert.equal(req.headers['content-range'],'0-'+(n-1)+'/'+n);
          expectedFilename=path.split('/').at(-1);upload=JSON.parse(data);
          assert.equal(upload.policy.name,name);assert.equal(upload.policy.urls[0].name,'/api/orders');
          assert.equal(upload.policy.template.name,'POLICY_TEMPLATE_FUNDAMENTAL');
          return reply({remainingByteCount:0});
        }
        if(path.endsWith('/tasks/import-policy/')){
          assert.deepEqual(JSON.parse(data),imports?{filename:expectedFilename,policyReference:{link:'https://localhost/mgmt/tm/asm/policies/created'}}:{filename:expectedFilename,name});
          imports++;
          return reply({status:'NEW',id:'job'});
        }
        if(path.endsWith('/tasks/export-policy')){
          assert.equal(JSON.parse(data).format,'json');
          return reply({status:'COMPLETED',id:'export',file:JSON.stringify({policy:{...deployed.policy,fullPath:row.fullPath,description:'Expanded defaults'}})});
        }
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
    browser=await chromium.launch(process.env.CHROMIUM_PATH?{executablePath:process.env.CHROMIUM_PATH}:{});
    const page=await browser.newPage({viewport:{width:390,height:844}});
    page.setDefaultTimeout(6500);page.on('pageerror',e=>errors.push(e.message));
    page.on('response',async r=>{if(r.status()>=400)console.error(r.url(),await r.text())});
    const click=name=>page.getByRole('button',{name,exact:true}).click();
    const next=()=>page.click('#guideActions .primary');
    await page.goto('http://127.0.0.1:'+port);
    page.on('dialog',dialog=>dialog.accept());
    page.on('request',req=>{
      if(/\/api\/(sandbox\/|setup\/|replay)/.test(req.url()))errors.push('Unexpected replay dependency');
    });
    assert.match(await page.innerText('#chooseDevice'),/Manage BIG-IP policies/);
    await page.click('#chooseNew');
    await page.fill('#guideBody input','local-draft');
    await next();await next();
    assert.equal(await page.innerText('#stepLabel'),'STEP 4 OF 4');
    assert(!await page.isVisible('#setup-virtual'));
    assert(!await page.isVisible('#trafficFile'));
    await click('Connect to BIG-IP');await page.fill('#token',token);await page.click('#connect');
    await page.fill('#sourceHost',host);await page.click('#sourceProbe');await page.check('#sourceTrust');
    await page.selectOption('#sourceMethod','token');await page.fill('#sourceToken','fixture-token');
    await page.click('#sourceConnect');await page.click('#inspectDevice');
    await page.getByText(/Wizard policies and limited inactive edits/).waitFor();
    await click('Use this BIG-IP');
    assert.match(await page.innerText('#guideBody'),/\/Common\/local-draft/);
    await click('Preview deployment');
    await page.waitForSelector('.inactiveDialog input');
    assert.match(await page.innerText('.inactiveDialog'),/\/Common\/local-draft/);
    await click('Cancel');assert(!upload);
    await click('Start over');
    await page.click('#chooseDevice');
    await click('Create your first policy');
    const resume=()=>click('Resume policy creation');
    await page.fill('#guideBody input',name);
    await page.selectOption('#guideBody select','POLICY_TEMPLATE_FUNDAMENTAL');await next();
    await page.fill('#guideBody .inlinePath input','/api/orders');await click('Add endpoint');
    const back=()=>page.locator('#guideActions button').first().click();
    await back();await back();
    assert(await page.isVisible('#sources'));
    assert.match(await page.innerText('#resumeCreation'),/Protection/);
    await resume();
    await page.locator('#stepLabel').filter({hasText:'STEP 3 OF 4'}).waitFor();
    assert.equal(await page.innerText('#stepLabel'),'STEP 3 OF 4');
    assert.match(await page.innerText('#guideBody'),/api\/orders/);
    await next();
    assert.equal(await page.innerText('#stepLabel'),'STEP 4 OF 4');
    assert(!await page.isVisible('#trafficFile'));
    assert(!/sandbox PASS|Readiness for staging/.test(await page.innerText('#guideBody')));
    await click('Preview deployment');
    const confirm=page.locator('.inactiveDialog input');
    await confirm.waitFor();
    assert(!upload);assert.equal(imports,0);
    assert.match(await page.innerText('.inactiveDialog'),/17\.5\.1\.6 build 0\.0\.25/);
    await click('Cancel');assert(!upload);
    await click('Preview deployment');await confirm.fill(name);
    const recovery=()=>page.evaluate(()=>sessionStorage.getItem('studio.creation.v1'));
    const saved=await recovery();
    assert(!saved.includes('fixture-token')&&!saved.includes(host)&&!saved.includes(token)&&!saved.includes('ticket'));
    const selected=await page.inputValue('#guideBody select');
    assert(selected&&JSON.parse(saved).target===selected);
    await page.reload();await resume();
    await page.getByText('Review your new policy').waitFor();
    assert.equal(await page.inputValue('#guideBody select'),selected);
    assert(!await confirm.isVisible());assert.equal(imports,0);
    await click('Preview deployment');
    assert.equal(await confirm.inputValue(),'');
    await confirm.fill('wrong');
    assert(await page.isDisabled('.inactiveDialog .primary'));
    await confirm.fill(name);
    assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
    await click('Deploy inactive policy');await click('View policies');
    await page.waitForSelector('#sourceRows button');
    assert.equal(await recovery(),null);
    assert.match(await page.innerText('#sourceRows'),/stl-test-policy/);
    await page.locator('#sourceFeedback').filter({hasText:'verified inactive'}).waitFor();
    await click('Open in editor');
    assert.equal(await recovery(),null);
    await page.check('input[name=wizardMode][value=blocking]');
    await next();await next();await next();
    await click('Preview update');
    const change=page.locator('.revisions');
    await change.getByText(/Modified · enforcementMode/).waitFor();
    assert.equal(imports,1);
    assert.match(await change.innerText(),/transparent.*→.*blocking/);
    assert(await change.getByRole('button',{name:'Update inactive policy'}).isDisabled());
    await change.locator('input').fill(name);
    await click('Update inactive policy');
    await change.getByText('Update verified').waitFor();
    assert.equal(row.enforcementMode,'blocking');
    await change.getByRole('button',{name:'View policies'}).click();
    await click('Version history');
    await click('Compare and restore');
    await change.getByText(/Modified · enforcementMode/).waitFor();
    assert.match(await change.innerText(),/blocking.*→.*transparent/);
    assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
    await click('Back to history');
    assert.equal(imports,2);
    await click('Compare and restore');await change.locator('input').fill(name);
    await click('Restore inactive policy');await change.getByText('Restore verified').waitFor();
    assert.equal(row.enforcementMode,'transparent');
    await change.getByRole('button',{name:'View policies'}).click();
    await click('Version history');await change.getByText('Before restore').waitFor();
    assert.equal(await change.locator('.versionRow').count(),2);
    await change.getByRole('button',{name:'Close'}).click();
    const report=await page.evaluate(async()=>{
      const res=await fetch('/api/audit/report',{method:'POST',headers:{'Content-Type':'application/json',
        'X-Studio-Session':sessionStorage.getItem('studio.session')},body:'{}'});
      return res.json();
    });
    const audit=report.items.find(r=>r.op==='bigip/create-inactive'&&r.status==='success');
    assert.equal(audit.targets,1);assert.match(audit.policy,/^[a-f0-9]{64}$/);
    assert(!JSON.stringify(report).includes('fixture-token'));
    const updates=report.items.filter(r=>r.op==='bigip/update-inactive'&&r.status==='success');
    assert.deepEqual(updates.map(r=>r.change).sort(),['restore','update']);
    assert.equal(updates[0].previous,updates[1].policy);
    assert(updates.every(r=>r.targets===1&&r.policy.length===64));
    assert.equal(imports,3);assert.deepEqual(errors,[]);
    assert(!fs.readFileSync(dir+'/studio.json','utf8').includes('fixture-token'));
    await page.click('#sourceNew');await page.fill('#guideBody input','discard-at-logout');
    assert(await recovery());await next();await next();
    await page.click('#progress button');
    await page.click('#chooseDevice');
    await click('Disconnect');
    await page.waitForSelector('#sourceForm');
    await page.reload();await resume();
    await page.getByText('Review your new policy').waitFor();
    assert(!await page.getByRole('button',{name:'Preview deployment'}).isVisible());
    assert.match(await page.innerText('#guideBody'),/Reconnect to/);
    assert.equal(imports,3);
    await page.click('#access');
    await page.getByText('Sign in',{exact:true}).first().waitFor();
    assert.equal(await recovery(),null);
    console.log('RC.14.1 mobile wizard passed without a controller or VS while fleet replay proof was mandatory with real Studio, pinned HTTPS, 17.5.1.6 fixture, empty inventory, preview, cancellation, inactive import, update, restore and verified readback.');
  }finally{
    https.request=original;tls.connect=connect;http.Server.prototype.listen=listen;
    if(browser)await browser.close();
    server?.close();device?.close();fs.rmSync(dir,{recursive:true,force:true});
  }
})().catch(e=>{console.error(e);process.exitCode=1});
