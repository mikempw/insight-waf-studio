// Exercise the actual UI on a disposable local Studio. Mock all device and staging calls.
const {chromium}=require('playwright');
const assert=require('node:assert/strict');
const fs=require('node:fs');
(async()=>{
  const browser=await chromium.launch(process.env.CHROMIUM_PATH?{executablePath:process.env.CHROMIUM_PATH}:{});
  try{
    const p=await browser.newPage({viewport:{width:390,height:844},acceptDownloads:true});
    p.setDefaultTimeout(5000);
    const errors=[],calls=[],base='http://127.0.0.1:8011/';
    p.on('pageerror',e=>errors.push(e.message));
    p.on('dialog',d=>d.accept());
    const raw=fs.readFileSync('samples/portal.json','utf8');
    const xml=fs.readFileSync('samples/portal.xml','utf8');
    const sources=[{id:'x',name:'Lab',host:'lab.example.test',connected:true}];
    const replies={
      session:{session:'temporary-test-session'},
      state:{demo:true,enabled:true,workEnabled:true,devices:[{id:'lab-1'}],versions:[],activity:[]},
      'bigip/devices':{sources:[]},
      'bigip/connect':{sources,id:'x',rows:[{id:'a',name:'customer-portal',partition:'Common',mode:'transparent'}]},
      'bigip/export':{sources,raw},
      'work-plan':{name:'customer-portal',ids:['lab-1'],demo:true,hash:'test',ticket:'fixture',preview:raw},
      'work-stage':{results:[{device:'lab-1',status:'Simulated'}]}
    };
    await p.route('**/*',r=>{
      const req=r.request(),url=req.url();
      if(!url.startsWith(base)){errors.push('Unexpected external request');return r.abort()}
      if(!url.startsWith(base+'api/'))return r.continue();
      const op=url.slice((base+'api/').length);
      calls.push([op,req.postDataJSON()]);
      if(!Object.hasOwn(replies,op)){errors.push(op);return r.abort()}
      return r.fulfill({json:replies[op]});
    });
    const click=name=>p.getByRole('button',{name,exact:true}).first().click();
    const next=()=>p.click('#guideActions .primary');
    const back=()=>p.locator('#guideActions button').first().click();
    const reset=()=>click('Start over');
    const name=p.locator('#guideBody input').first();
    const step=async n=>assert.match(await p.innerText('#stepLabel'),new RegExp('STEP '+n+' OF'));
    const fit=async()=>assert.ok(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),await p.innerText('#stepTitle'));
    const download=async()=>{
      const [file]=await Promise.all([p.waitForEvent('download'),next()]);
      return fs.readFileSync(await file.path(),'utf8');
    };
    const upload=async(filename,text)=>{
      const [file]=await Promise.all([p.waitForEvent('filechooser'),p.click('#chooseFile')]);
      await file.setFiles({name:filename,mimeType:'application/octet-stream',buffer:Buffer.from(text)});
      await p.waitForSelector('#guideBody input');
    };
    await p.goto(base);
    await step(1);await fit();
    await p.click('#switchView');await p.click('#switchView');await step(1);
    await p.click('#chooseNew');await next();await step(2);await fit();
    assert.match(await p.innerText('#notice'),/letter/);
    await name.fill('Portal');await next();await step(3);await fit();
    await p.fill('#guideBody .inlinePath input','/api/orders');await next();await step(3);
    await click('Add endpoint');await back();await step(2);
    await p.selectOption('#guideBody select','POLICY_TEMPLATE_FUNDAMENTAL');
    await next();await p.click('#switchView');await p.click('#switchView');await step(3);
    await next();await step(4);await fit();
    await next();await step(5);await fit();
    const doc=JSON.parse(await download()).policy;
    assert.equal(doc.name,'Portal');assert.equal(doc.template.name,'POLICY_TEMPLATE_FUNDAMENTAL');
    assert.equal(doc.urls[0].name,'/api/orders');assert.equal(doc['json-profiles'].length,1);
    await reset();
    const fundamental='POLICY_TEMPLATE_FUNDAMENTAL',comprehensive='POLICY_TEMPLATE_COMPREHENSIVE';
    await p.click('#chooseDemo');
    assert.equal(await p.inputValue('#guideBody select'),fundamental);
    await p.selectOption('#guideBody select',comprehensive);
    await next();await next();await p.click('#practiceTraffic');
    await p.waitForSelector('#trafficRows tr');await fit();await next();await fit();
    assert.match(await p.innerText('#guideBody'),/4 requests · 1 changed/);
    assert.match(await p.innerText('#guideBody'),/Fundamental → Comprehensive/);
    assert.equal(JSON.parse(await download()).policy.template.name,comprehensive);
    await click('Edit basics');await p.selectOption('#guideBody select',fundamental);await next();await next();
    assert.ok(await p.isHidden('#trafficResults'));await next();await reset();

    const other=JSON.parse(raw);other.policy.futureOption={value:7};
    await upload('existing.json',JSON.stringify(other));
    await name.fill('Updated');await p.check('input[name=wizardMode][value=blocking]');
    const preview=async target=>{
      await click('Change template');
      assert.ok(await p.isDisabled('.templateDialog .primary'));
      await p.selectOption('.templateDialog select',target);
      assert.ok(await p.isEnabled('.templateDialog .primary'));
      assert.ok(await p.locator('.templateDialog').evaluate(d=>d.scrollWidth<=d.clientWidth));
    };
    await preview(comprehensive);
    assert.match(await p.innerText('.templateImpact'),/Rapid Deployment → Comprehensive/);
    assert.match(await p.innerText('.templateImpact'),/6 on · 0 off · 0 unspecified/);
    await click('Cancel');
    assert.equal(await p.innerText('.templateRow b'),'Rapid Deployment');
    await preview(fundamental);await click('Apply to draft');
    assert.equal(await p.innerText('.templateRow b'),'Fundamental');
    assert.equal(await name.inputValue(),'Updated');
    await next();await next();
    await p.setInputFiles('#trafficFile',{name:'sample.ndjson',mimeType:'application/json',
      buffer:Buffer.from('{"method":"GET","path":"/"}\n')});
    await p.click('#runTraffic');await p.waitForSelector('#trafficRows tr');await next();
    const expected=structuredClone(other);
    Object.assign(expected.policy,{name:'Updated',enforcementMode:'blocking',template:{name:fundamental}});
    assert.deepEqual(JSON.parse(await download()),expected);
    await click('Edit basics');await preview(comprehensive);await click('Apply to draft');
    await next();await next();assert.ok(await p.isHidden('#trafficResults'));
    await next();await reset();
    await p.setViewportSize({width:1280,height:850});
    await upload('unmodified.json',raw);
    await preview(comprehensive);await p.keyboard.press('Escape');
    await next();await next();await next();
    assert.equal(await download(),raw);await reset();
    await upload('undo.json',raw);
    await preview(comprehensive);await click('Apply to draft');
    await p.click('#switchView');await p.click('#workUndo');await p.click('#switchView');
    assert.equal(await p.innerText('.templateRow b'),'Rapid Deployment');
    await next();await next();await next();assert.equal(await download(),raw);await reset();
    await upload('existing.xml',xml);
    assert.equal(await p.locator('.templateRow button').count(),0);
    assert.match(await p.innerText('#guideBody'),/declarative JSON export/);
    await p.check('input[name=wizardMode][value=blocking]');await next();
    await p.check('#guideBody [aria-label$=" block"]');await next();await step(4);
    assert.equal(await download(),xml.replace('transparent','blocking').replace('<block>false','<block>true'));
    await reset();assert.deepEqual(calls,[]);
    await p.click('#chooseDevice');await p.click('#close');await step(1);
    await p.click('#chooseDevice');await p.fill('#token','fixture');await p.click('#connect');
    await p.fill('#sourceHost','lab.example.test');await p.fill('#sourceUser','operator');
    await p.fill('#sourcePassword','fixture');await p.click('#sourceConnect');
    await p.click('#sourceRows button');await name.waitFor();await step(2);
    assert.equal(await name.inputValue(),'customer-portal');
    await preview(fundamental);await click('Apply to draft');
    await next();await next();await next();await click('Review staging');
    await p.check('#devices input');await p.click('#plan');await p.waitForSelector('#confirm');
    assert.ok(await p.isDisabled('#stage'));
    assert.deepEqual(calls.map(c=>c[0]),['session','state','bigip/devices','bigip/connect','bigip/export','work-plan']);
    const staged=JSON.parse(raw);staged.policy.template.name=fundamental;
    assert.deepEqual(JSON.parse(calls.at(-1)[1].raw),staged);
    await p.fill('#confirm','customer-portal');await p.click('#stage');
    await p.getByText('lab-1 · Simulated',{exact:true}).waitFor();
    assert.equal(calls.at(-2)[0],'work-stage');await back();await step(5);
    assert.deepEqual(errors,[]);
    console.log('Wizard passed · mobile, new, example, replay, JSON, XML, mocked device and staging');
  }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});
