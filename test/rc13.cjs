// Chrome can run on Windows while the disposable server uses Linux directory fsync.
const {chromium}=require('playwright');
const {spawn}=require('node:child_process');
const {createInterface}=require('node:readline');
const {randomBytes}=require('node:crypto');
const assert=require('node:assert/strict');

(async()=>{
  const token=randomBytes(32).toString('hex'),host='192.0.2.52',name='stl-test-policy';
  const [bin,...args]=process.platform==='win32'?['wsl.exe','-e',process.env.STUDIO_WSL_NODE||'node']:[process.execPath];
  const child=spawn(bin,[...args,'test/rc13-fixture.cjs'],{stdio:['pipe','pipe','inherit']});
  const exit=new Promise(resolve=>child.once('exit',resolve));
  const lines=createInterface({input:child.stdout});
  let browser,port,previews=0;
  const errors=[];
  try{
    child.stdin.write(token+'\n');
    for await(const line of lines){
      if(/^FIXTURE_READY \d+$/.test(line)){port=Number(line.split(' ')[1]);break}
    }
    assert.ok(port,'TLS fixture failed to start');
    browser=await chromium.launch(process.env.CHROMIUM_PATH?{executablePath:process.env.CHROMIUM_PATH}:{});
    const page=await browser.newPage({viewport:{width:390,height:844}});
    page.setDefaultTimeout(6500);page.on('pageerror',e=>errors.push(e.message));
    page.on('response',async r=>{if(r.status()>=400)console.error(r.url(),await r.text())});
    const click=name=>page.getByRole('button',{name,exact:true}).click();
    const next=()=>page.click('#guideActions .primary');
    const origin='http://127.0.0.1:'+port;
    // WSL creates the loopback forwarder after listen() resolves.
    for(let n=0;n<60;n++){
      const ready=await fetch(origin+'/readyz',{signal:AbortSignal.timeout(500)}).catch(()=>null);
      if(ready?.ok&&(await ready.json()).serving)break;
      await new Promise(resolve=>setTimeout(resolve,100));
    }
    await page.goto(origin);
    page.on('dialog',dialog=>dialog.accept());
    page.on('request',req=>{
      if(req.url().endsWith('/api/bigip/create-preview'))previews++;
      if(/\/api\/bigip\/(create|update)-inactive$/.test(req.url()))errors.push('Unexpected write');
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
    async function checkPreview(policy){
      const dialog=page.locator('.inactiveDialog');
      await dialog.getByText(/Device writes disabled/).waitFor();
      assert.match(await dialog.innerText(),/17\.5\.1\.6 build 0\.0\.25/);
      assert((await dialog.innerText()).includes('/Common/'+policy));
      assert.equal(await dialog.locator('input').count(),0);
      assert.deepEqual(await dialog.getByRole('button').allTextContents(),['Close']);
      await dialog.getByRole('button',{name:'Close'}).click();
    }
    await checkPreview('local-draft');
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
    await checkPreview(name);
    const recovery=()=>page.evaluate(()=>sessionStorage.getItem('studio.creation.v1'));
    const saved=await recovery();
    assert(saved&&!saved.includes('fixture-token')&&!saved.includes(host)&&!saved.includes(token)&&!saved.includes('ticket'));
    const selected=await page.inputValue('#guideBody select');
    assert(selected&&JSON.parse(saved).target===selected);
    await page.reload();await resume();
    await page.getByText('Review your new policy').waitFor();
    assert.equal(await page.inputValue('#guideBody select'),selected);
    assert.equal(await page.locator('.inactiveDialog').count(),0);
    await click('Preview deployment');
    await checkPreview(name);
    assert.deepEqual(errors,[]);
    assert.equal(previews,3);
    console.log('Mobile policy preview, pinned HTTPS fixture, draft resume and zero device writes passed');
  }finally{
    if(browser)await browser.close();
    child.stdin.end();
    assert.equal(await exit,0);
  }
})().catch(e=>{console.error(e);process.exitCode=1});
