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
    const source=JSON.parse(fs.readFileSync('samples/portal.json','utf8'));
    source.policy.enforcementMode='blocking';
    source.policy.signatures=[{signatureId:200000001,enabled:false,alarm:true}];
    const raw=JSON.stringify(source),sources=[{id:'x',name:'Lab',host:'lab.example.test',connected:true}];
    const cve='CVE-2025-12345',time=Date.now();
    const row={application:'portal',deployment:'blue',component:'demo',version:'1',cve,time,scanId:'a',status:'open',
      lastAffected:{time,version:'1',scanId:'a'}};
    const replies={
      session:{session:'temporary-test-session'},
      state:{identity:{role:'admin',mode:'lab'},demo:true,enabled:true,workEnabled:true,devices:[],versions:[],activity:[]},
      'bigip/devices':{sources:[]},
      'bigip/connect':{sources,id:'x',rows:[{id:'a',name:source.policy.name,partition:'Common',mode:'blocking'}]},
      'bigip/export':{sources,raw},
      'bigip/compatibility':{sources,summary:{version:'17.1.0',build:'1',role:'ACTIVE',standalone:true,state:'Standalone',schema:'17.1 field index'}},
      'cve/status':{reviewDigest:'fixture',rows:[row,{...row,deployment:'green'}],mappings:[]},
      'bigip/coverage':{original:require('node:crypto').createHash('sha256').update(raw).digest('hex'),
        mode:'blocking',active:true,pending:false,checkedAt:time,total:1,policyCount:1,withReferences:1,
        matches:[{cve,id:'200000001',source:'device',installed:{revision:'3',custom:false},
          rule:{enabled:false,staging:true,block:true,inPolicy:true,prior:null}}]}
    };
    await p.route('**/*',r=>{
      const req=r.request(),url=req.url();
      if(!url.startsWith(base)){errors.push('External request');return r.abort()}
      if(!url.startsWith(base+'api/'))return r.continue();
      const op=url.slice((base+'api/').length);
      calls.push([op,req.postDataJSON()]);
      if(!Object.hasOwn(replies,op)){errors.push(op);return r.abort()}
      return r.fulfill({json:replies[op]});
    });
    const click=name=>p.getByRole('button',{name,exact:true}).first().click();
    const next=()=>p.click('#guideActions .primary');
    const download=async trigger=>{
      const [file]=await Promise.all([p.waitForEvent('download'),trigger()]);
      return JSON.parse(fs.readFileSync(await file.path(),'utf8'));
    };
    await p.goto(base);
    await p.click('#chooseDevice');await p.fill('#token','fixture');await p.click('#connect');
    await p.fill('#sourceHost','lab.example.test');await p.fill('#sourceUser','operator');
    await p.fill('#sourcePassword','fixture');await p.click('#sourceConnect');
    await p.click('#inspectDevice');
    const compatibility=await download(()=>p.click('#saveCompatibility'));
    assert.equal(compatibility.role,'ACTIVE');assert(!JSON.stringify(compatibility).includes('lab.example.test'));
    await p.click('#sourceRows button');await p.waitForSelector('#guideBody input');await next();
    await click('Review CVE coverage');
    await p.waitForSelector('#coverageTarget');
    assert(await p.isDisabled('#coverageRun'));
    await p.selectOption('#coverageTarget',{index:1});await p.click('#coverageRun');
    await p.click('#cveRows .signatureEvidence summary');
    const report=await download(()=>p.click('#coverageExport'));
    assert.equal(report.findings[0].matches[0].state,'disabled');
    assert.equal(report.deployment,'blue');assert.match(report.draftHash,/^[0-9a-f]{64}$/);
    assert.deepEqual(calls.at(-1)[1],{id:'x',policy:'a',application:'portal',deployment:'blue',reviewDigest:'fixture',original:report.original});
    await p.selectOption('#coverageTarget',{index:2});assert(await p.isHidden('#coverageExport'));
    await p.selectOption('#coverageTarget',{index:1});await p.click('#coverageRun');
    await p.click('#cveRows .signatureEvidence summary');
    await click('Preview sandbox change');
    assert(await p.locator('#cveDialog').evaluate(d=>d.scrollWidth<=d.clientWidth+1));
    await click('Cancel');assert.equal(await p.locator('.signaturePreview').count(),0);
    await click('Preview sandbox change');await click('Apply to draft and test');
    await p.getByText('Capture from BIG-IP',{exact:true}).waitFor();
    assert.match(await p.innerText('#stepLabel'),/STEP 4 OF/);
    await next();const candidate=await download(next);
    Object.assign(source.policy.signatures[0],{enabled:true,performStaging:false,block:true});
    assert.deepEqual(candidate,source);
    assert.equal(calls.at(-1)[0],'bigip/coverage');assert.deepEqual(errors,[]);
    console.log('RC.11 browser checks passed · deployment selection, evidence, cancel, draft and sandbox handoff');
  }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});
