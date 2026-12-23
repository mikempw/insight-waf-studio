// Run against a throwaway local Studio with Playwright and Chromium installed.
const {chromium}=require('playwright');
const assert=require('node:assert/strict');
const fs=require('node:fs');
(async()=>{
  const options=process.env.CHROMIUM_PATH?{executablePath:process.env.CHROMIUM_PATH}:{};
  const browser=await chromium.launch(options);
  try{
    const page=await browser.newPage({viewport:{width:1280,height:850},acceptDownloads:true});
    page.setDefaultTimeout(4500);
    const errors=[],post=[];
    page.on('pageerror',e=>errors.push(e.message));
    page.on('dialog',d=>d.accept());
    page.on('request',r=>{if(r.method()!=='GET'||!r.url().startsWith('http://127.0.0.1:8011/'))post.push(r.method())});
    await page.goto('http://127.0.0.1:8011/');
    const click=name=>page.getByRole('button',{name,exact:true}).first().click();
    const dialog=page.locator('#workDialog');
    const field=name=>dialog.getByLabel(name);
    const submit=async()=>{await page.click('#applyWork');await dialog.waitFor({state:'hidden',timeout:3000}).catch(async e=>{throw Error((await page.innerText('#dialogError'))||e.message)})};
    const download=async id=>{
      const [file]=await Promise.all([page.waitForEvent('download'),page.click(id)]);
      return fs.readFileSync(await file.path());
    };
    const upload=(sel,name,body)=>page.setInputFiles(sel,{name,mimeType:'application/json',buffer:Buffer.from(body)});
    const text=async(selector,str)=>page.locator(selector).getByText(str,{exact:true}).first().waitFor();
    await click('Advanced tools');
    await click('Create JSON profile');
    await field('Profile name').fill('checkout');
    await field('Array length').fill('3');
    await field('Parse parameters').selectOption('false');
    await field('Sensitive JSON fields').fill('card');
    await submit();
    await click('Assign profile');
    await field('Path, wildcard').fill('/api/orders');await submit();
    const initial=JSON.parse(await download('#exportDoc'));
    assert.equal(initial.policy.urls[0].urlContentProfiles[0].contentProfile.name,'checkout');
    await click('Overview');await click('Attach schemas');
    await field('Primary schema').setInputFiles({name:'primary.json',mimeType:'application/json',buffer:Buffer.from('{"type":"object"}')});
    await submit();
    await click('Overview');await click('Inspect');
    await click('Edit profile');assert(await field('Parse parameters').isDisabled());await page.click('#cancelWork');
    const snapshot=async()=>{
      await page.click('#checkpoint');
      await field('Passphrase ·').fill('synthetic demo passphrase');
      await field('Repeat passphrase').fill('synthetic demo passphrase');
      return download('#applyWork');
    };
    const protectedCopy=await snapshot();
    await page.click('#closeDoc');
    await upload('#docFile','demo.iwaf',protectedCopy);
    await field('Passphrase').fill('synthetic demo passphrase');await submit();
    await text('#workPane','checkout');
    await click('Change review');await text('#workPane','Added · policy / urls');
    await click('Blocking settings');await page.getByLabel('Filter violations').fill('VIOL_JSON_MALFORMED');
    await click('Block On');await click('Undo');await click('Redo');
    await click('Replay traffic');await page.click('#runExample');await text('#trafficRows','Changed');
    await page.selectOption('#resultScope','changed');
    assert.equal(await page.locator('#trafficRows tr').count(),1);
    await page.click('#clearTraffic');
    await upload('#trafficFile','sample.har',JSON.stringify({log:{entries:[{request:{url:'https://example.test/api/orders?pass=private',method:'POST',postData:{mimeType:'application/json',text:'{"items":[1,2,3,4]}'}}}]}}));
    await page.click('#runTraffic');
    await text('#trafficRows','VIOL_JSON_FORMAT');
    const report=JSON.parse(await download('#saveReport'));
    assert.equal(report.cases.length,1);assert(!JSON.stringify(report).includes('private'));
    await click('Policy workspace');
    await upload('#docFile','test.xml',fs.readFileSync('samples/portal.xml'));
    await click('Edit XML source');
    const area=field('Policy source');const xml=await area.inputValue();
    await area.fill(xml.replace('<policy ','<policy test="ok" '));await submit();
    assert.match((await download('#exportDoc')).toString(),/test="ok"/);
    await upload('#docFile','test.json',JSON.stringify(initial));await text('#workPane','checkout');
    await page.setViewportSize({width:390,height:844});
    for(const id of ['work','lab','editor','imported']){
      await page.click('[data-tab="'+id+'"]');
      const overflow=await page.evaluate(()=>document.documentElement.scrollWidth-window.innerWidth);
      if(process.env.SHOTS)await page.screenshot({path:process.env.SHOTS+id+'.png'});
      assert.equal(overflow,0,id+' has horizontal overflow');
    }
    assert.deepEqual(errors,[]);assert.deepEqual(post,[]);
    console.log('Chromium passed on desktop and mobile widths, including profile creation, assignments, schema import, snapshot recovery, undo, replay, XML and offline privacy');
  }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});
