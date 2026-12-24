const {chromium}=require('playwright');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const fs=require('node:fs'),os=require('node:os'),http=require('node:http');
const {randomBytes}=require('node:crypto');
const assert=require('node:assert/strict');

(async()=>{
  const dir=fs.mkdtempSync(os.tmpdir()+'/studio-rc10-'),token=randomBytes(32).toString('hex');
  fs.writeFileSync(dir+'/token',token);
  const probe=http.createServer();
  probe.listen(0,'127.0.0.1');await once(probe,'listening');
  const port=probe.address().port;await new Promise(done=>probe.close(done));
  // A Windows directory handle cannot provide Studio's required fsync.
  const wsl=process.platform==='win32';
  const child=wsl?spawn('wsl.exe',['-e','python3','test/wsl-browser-fixture.py','rc10',String(port),
    process.env.STUDIO_WSL_NODE||'node'],{stdio:['pipe','pipe','inherit']}):spawn(process.execPath,['server.mjs'],{env:{PORT:String(port),BIND:'127.0.0.1',STUDIO_DATA:dir,TOKEN_FILE:dir+'/token',REQUIRE_SANDBOX_PASS:'yes'},stdio:['ignore','pipe','inherit']});
  if(wsl)child.stdin.write(token+'\n');
  let browser;
  try{
    await Promise.race([once(child.stdout,'data'),once(child,'exit').then(()=>{throw Error('Studio failed to start')})]);
    browser=await chromium.launch(process.env.CHROMIUM_PATH?{executablePath:process.env.CHROMIUM_PATH}:{});
    const p=await browser.newPage({viewport:{width:390,height:844}});
    p.setDefaultTimeout(5500);
    const errors=[];
    p.on('pageerror',e=>errors.push(e.message));p.on('dialog',d=>d.accept());
    const base='http://127.0.0.1:'+port;
    p.on('request',r=>{if(!r.url().startsWith(base+'/'))errors.push('External request')});
    const click=name=>p.getByRole('button',{name,exact:true}).click();
    const blob=(name,data)=>({name,mimeType:'application/json',buffer:Buffer.from(JSON.stringify(data))});
    // Windows may not forward the WSL loopback port until after listen().
    const deadline=Date.now()+12000;
    while(true){
      const ready=await fetch(base+'/readyz',{signal:AbortSignal.timeout(500)}).catch(()=>null);
      if(ready?.ok&&(await ready.json()).serving===true)break;
      if(child.exitCode!==null||Date.now()>=deadline)throw Error('Fixture readiness failed before browser navigation');
      await new Promise(done=>setTimeout(done,100));
    }
    await p.goto(base);
    await p.click('#chooseTest');
    const doc=JSON.parse(fs.readFileSync('samples/portal.json'));
    for(const [i,label] of ['Original policy','Modified policy'].entries()){
      doc.policy.name=i?'new-portal':'old-portal';
      await p.getByLabel(label,{exact:true}).setInputFiles(blob('policy.json',doc));
    }
    await p.click('#guideActions .primary');
    await p.waitForSelector('#trafficFile');
    await p.click('#guideActions .primary');
    await click('Save on this browser');
    const pass=randomBytes(24).toString('hex');
    for(const input of await p.locator('#dialogBody input').all())await input.fill(pass);
    await click('Save draft');
    await p.waitForSelector('#workDialog',{state:'hidden'});
    await p.reload();
    await click('Unlock saved draft');
    await p.fill('#dialogBody input',pass);await click('Unlock');
    await p.waitForSelector('#guideBody input');
    assert.equal(await p.locator('#guideBody input').first().inputValue(),'new-portal');
    await p.click('#progress button');
    await click('Remove saved draft');
    await p.waitForSelector('#resumeLocal',{state:'hidden'});
    await click('Live traffic replay setup');await p.fill('#token',token);await p.click('#connect');
    await p.getByRole('button',{name:'Configure replay controller'}).waitFor();
    const denial=await p.evaluate(async raw=>{
      const send=async(path,data)=>{
        const r=await fetch('/api/'+path,{method:'POST',headers:{'Content-Type':'application/json',
          'X-Studio-Session':sessionStorage.getItem('studio.session')},body:JSON.stringify(data)});
        return {status:r.status,body:await r.json()};
      };
      const data={raw,ids:['lab-1']};
      const plan=await send('work-plan',data);
      if(plan.status!==200)throw Error(plan.body.error);
      return send('work-stage',{...data,ticket:plan.body.ticket,confirm:plan.body.name});
    },fs.readFileSync('samples/portal.json','utf8'));
    assert.equal(denial.status,400);assert.match(denial.body.error,/sandbox session/);
    await click('Configure replay controller');
    assert.match(await p.innerText('#setupStep'),/LIVE TRAFFIC REPLAY/);
    assert(await p.isVisible('#setup-virtual'));
    await click('Continue');
    assert(await p.isVisible('#setupError'));
    assert(await p.isVisible('#setup-virtual'));
    const values={src:'192.0.2.11',srcDNS:'source.example.test',virtual:'/Common/app',pool:'/Common/backend',sourceIP:'198.18.255.2',
      ve:'192.0.2.21',veDNS:'ve.example.test',hostname:'ve.example.test',vip:'192.0.2.22',app:'app.example.test',veIP:'198.18.255.3',
      controller:'192.0.2.10',worker:'192.0.2.12',receiver:'receiver.example.test',ui:'lab-waf-replay.insight.svc',
      capturePin:'a'.repeat(64),vePin:'b'.repeat(64),paths:'/orders',peak:'100'};
    await p.check('#setup-pair');await p.waitForSelector('#setup-peerIP');
    await p.uncheck('#setup-pair');assert(await p.isHidden('#setup-peerIP'));
    for(let i=0;i<5;i++){
      for(const [k,v] of Object.entries(values))if(await p.locator('#setup-'+k).count())await p.fill('#setup-'+k,v);
      assert(await p.locator('#setupDialog').evaluate(d=>d.scrollWidth<=d.clientWidth+1));
      await click('Continue');
    }
    await click('Generate configuration');
    const [download]=await Promise.all([p.waitForEvent('download'),click('Download live.config.json')]);
    const config=JSON.parse(fs.readFileSync(await download.path()));
    assert.equal(config.guided_replay,false);assert.equal(config.bind_ip,values.controller);
    assert(!JSON.stringify(config).includes(token));
    await p.click('#setupClose');
    await click('CVE review');
    const upload=async(button,data)=>{
      const [chooser]=await Promise.all([p.waitForEvent('filechooser'),click(button)]);
      await chooser.setFiles(blob('sample.json',data));
    };
    const scan={scanId:'initial',application:'portal',deployment:'lab',scannedAt:'2025-02-01T00:00:00Z',
      findings:[{component:'demo',version:'1',status:'affected',cve:'CVE-2025-12345'}]};
    await upload('Import scan',scan);
    await p.getByText(/demo 1 · Open/).waitFor();
    await upload('Import NVD JSON',{version:'2.0',vulnerabilities:[{cve:{id:'CVE-2025-12345',lastModified:'2025-01-01T00:00:00.000',cisaExploitAdd:'2025-01-01'}}]});
    await p.locator('#cveRows').getByText(/Known exploited/).waitFor();
    await p.locator('#referenceOptions summary').click();
    await upload('Replace references',{version:1,mappings:[{cve:'CVE-2025-12345',signatureId:200000001,
      source:'https://my.f5.com/manage/s/article/K123',reviewedAt:'2025-02-01'}]});
    await p.getByText(/1 administrator references/).waitFor();
    await click('Clear references');
    await p.getByText(/0 administrator references/).waitFor();
    scan.scanId='second';scan.scannedAt='2025-03-01T00:00:00Z';
    scan.findings[0].status='fixed';scan.findings[0].version='2';
    await upload('Import scan',scan);
    await p.getByText(/demo 2 · Reported fixed/).waitFor();
    await p.click('#cveClose');assert.deepEqual(errors,[]);
    console.log('RC.10 browser checks passed · policy pair, encrypted resume, registration and CVE reports');
  }finally{
    await browser?.close();
    if(child.exitCode===null){if(wsl)child.stdin.end();else child.kill();await once(child,'exit')}
    fs.rmSync(dir,{recursive:true,force:true});
  }
})().catch(e=>{console.error(e);process.exitCode=1});
