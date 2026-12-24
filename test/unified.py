"""Local integration fixture. No live BIG-IP, keys or network outside loopback."""
from pathlib import Path
import tempfile,subprocess,os,json,secrets,time
from playwright.sync_api import sync_playwright
with tempfile.TemporaryDirectory() as tmp,sync_playwright() as pw:
 token=secrets.token_hex(24);path=Path(tmp)/'token';path.write_text(token)
 env=dict(PATH=os.environ['PATH'],HOME=tmp,BIND='127.0.0.1',PORT='8037',STUDIO_DATA=tmp,TOKEN_FILE=str(path),STUDIO_VERIFY_VE='yes',VE_HOST='192.0.2.52',VE_USER='fixture',VE_PINS='/test/no-pins',VE_KEY='/test/no-identity')
 node='./runtime/node' if Path('runtime/node').exists() else 'node'
 if os.name=='nt':
  proc=subprocess.Popen(['wsl.exe','-e','python3','test/wsl-browser-fixture.py','unified','8037',os.getenv('STUDIO_WSL_NODE','node')],stdin=subprocess.PIPE)
  proc.stdin.write((token+'\n').encode())
  proc.stdin.flush()
 else:
  proc=subprocess.Popen([node,'--require','./test/verify-fixture.cjs','server.mjs'],env=env)
 try:
  b=pw.chromium.launch(executable_path=os.environ['BROWSER'])
  p=b.new_page(viewport={'width':1280,'height':900});p.set_default_timeout(7000)
  errors=[];calls=[]
  p.on('pageerror',lambda e:errors.append(str(e)))
  p.on('console',lambda m:print(m.text[:250]) if m.type=='error' else None)
  p.on('dialog',lambda d:d.accept())
  p.on('request',lambda r:calls.append(r.url) if '/api/' in r.url else None)
  import urllib.request
  for _ in range(60):
   try:
    urllib.request.urlopen('http://127.0.0.1:8037/readyz',timeout=1).close();break
   except OSError:time.sleep(.1)
  p.goto('http://127.0.0.1:8037/')
  def click(id):p.click('#'+id)
  def tab(id):p.click('[data-v="v'+id+'"]')
  def run():
   click('vRun');p.wait_for_selector('#vRun:enabled');print(p.inner_text('#vState'),p.inner_text('#vTx'),p.inner_text('#vBack'),p.inner_text('#vRisk'),p.inner_text('#vWaf'))
  coverage=p.evaluate(Path('test/module-browser.js').read_text())
  print('Browser task matrix',coverage)
  assert coverage==dict(held=62,modeled=17,handoffs=1),coverage
  click('allModules')
  def flow(name):p.locator('#changeFlow').get_by_role('button',name=name,exact=True).click()
  def field(name,value):p.locator('#flowContent').get_by_role('textbox',name=name).fill(value)
  p.locator('#flowContent button').filter(has_text='LTM ·').first.click()
  field('Virtual server','/Common/shop');field('New default pool','/Common/green')
  flow('Add to change plan');flow('Continue to dry run');flow('Choose targets');flow('Repository');flow('Review plan')
  assert p.inner_text('#flowContent > pre')=='modify ltm virtual /Common/shop pool /Common/green'
  assert not p.is_visible('#planFile')
  flow('Verify offline');p.wait_for_selector('#ruleReport');assert 'Modeled risk blocks this change' in p.inner_text('#ruleReport')
  flow('Edit modules')
  p.locator('#flowContent button').filter(has_text='APM ·').first.click()
  field('Object or service','/Common/access');field('Desired change','Update profile')
  flow('Add to change plan');flow('Continue to dry run');flow('Choose targets');flow('Repository')
  field('Repository URL','https://git.example/team/config')
  flow('Review plan')
  assert p.locator('#changeFlow').get_by_role('button',name='Verify offline',exact=True).count()==0 and p.locator('#planFile').count()==0
  p.locator('#flowContent summary').filter(has_text='Plan JSON').click()
  with p.expect_download() as d:flow('Export plan')
  plan=json.loads(d.value.path().read_text())
  assert plan['status']=='BLOCKED' and len(plan['changes'])==2 and plan['rollbackRequired'] and plan['repository']['provider']=='GitHub'
  flow('Clear plan')
  click('openVerify');click('vSample');run()
  assert p.inner_text('#vTx')=='PASS' and p.inner_text('#vBack')=='Verified',p.inner_text('#vItems')
  tab('Undo');assert 'delete ltm pool /Common/green' in p.inner_text('#vScript')
  with p.expect_download() as d:click('vSaveUndo')
  assert 'pool /Common/blue' in d.value.path().read_text()
  tab('Config');sample=p.input_value('#vBatch')
  click('verifyClose');click('openVerify');assert p.input_value('#vBatch')==sample
  p.fill('#vBatch',sample.replace('shop pool /Common/green','shop pool /Common/missing'))
  assert p.is_disabled('#vSave') and p.is_disabled('#vSaveUndo')
  run();assert p.inner_text('#vState')=='Change blocked'
  tab('Config');p.fill('#vBatch','create ltm pool /Common/empty monitor /Common/tcp')
  run();assert p.inner_text('#vRisk')=='BLOCK' and p.inner_text('#vState')=='Change blocked'
  tab('Config');click('vClear');p.set_input_files('#vFile','offline/examples/bigip.conf')
  p.wait_for_selector('#vRun:enabled');assert 'objects' in p.inner_text('#vBaseline')
  click('vClear')
  for w in [360,390,800,1280]:
   p.set_viewport_size({'width':w,'height':850})
   for section in ['Config','Policy','Undo','Review','Lab']:
    tab(section)
    assert p.eval_on_selector('#verifyDialog','d=>d.scrollWidth<=d.clientWidth+1'),(w,section)
  click('verifyClose');click('allModules')
  p.locator('#flowContent button').filter(has_text='LTM \u00b7').first.click()
  p.locator('#flowContent select').first.select_option('Node connection limit')
  field('Node','/Common/n');field('Connection limit','11')
  flow('Back');flow('Resume unfinished edit');flow('Add to change plan')
  flow('Continue to dry run');flow('Choose targets');flow('Repository');flow('Review plan')
  baseline=b'#TMSH-VERSION: 17.5.1.6\nltm node /Common/n {\n address 192.0.2.11\n connection-limit 10\n}\nltm pool /Common/blue {\n members { /Common/n:8080 { address 192.0.2.11 } }\n monitor /Common/tcp\n}\n'
  p.set_input_files('#planFile',dict(name='base.conf',mimeType='text/plain',buffer=baseline))
  flow('Verify offline')
  p.locator('#changeFlow').get_by_role('button',name='Approval',exact=True).wait_for()
  flow('Back');flow('Review rollback')
  assert 'connection-limit 10' in p.inner_text('#flowContent'),p.inner_text('#flowContent')
  assert 'Offline simulation only' in p.inner_text('#flowContent')
  with p.expect_download() as d:flow('Save verification report')
  report=json.loads(d.value.path().read_text())
  assert report['tx']['change_report']['decision']=='READY_FOR_REVIEW'
  assert report['tx']['generated_rollback']['matches_baseline'] and report['device'] is None
  flow('Approval')
  p.locator('#flowContent summary').filter(has_text='Commands and verification hashes').click()
  with p.expect_download() as d:flow('Export for signed review')
  signing=json.loads(d.value.path().read_text())
  assert signing['rollbackRequired'] and not signing['deploymentEnabled']
  assert signing['changes'][0]['command']=='modify ltm node /Common/n connection-limit 11'
  flow('Approve simulation')
  assert p.get_by_role('button',name='Execute changes').is_disabled()
  flow('Back');flow('Back');flow('Back');flow('Edit modules');flow('Continue to dry run');flow('Choose targets')
  field('Planned device names','test-scope')
  flow('Repository');flow('Review plan')
  assert p.get_by_text('Review rollback',exact=True).count()==0
  assert p.get_by_role('button',name='Approval',exact=True).count()==0
  assert p.locator('#changeFlow').get_by_role('button',name='Verify offline',exact=True).is_visible()
  flow('Clear plan');click('openVerify');click('vClear')
  assert not calls,calls
  tab('Lab');click('vInspect');p.fill('#token',token);click('connect')
  p.wait_for_selector('#vPropose');click('vPropose');p.wait_for_selector('#vRun:enabled')
  assert p.input_value('#vBatch')=='modify ltm pool /Common/blue monitor /Common/http'
  run();tab('Lab');assert p.is_visible('#vIP')
  p.fill('#vIP','192.0.2.51');assert p.is_disabled('#vSend')
  p.fill('#vIP','192.0.2.52');click('vSend')
  p.wait_for_selector('#vRun:enabled');assert p.inner_text('#vNative')=='Review required',p.inner_text('#vResult')
  assert 'Deployment is blocked.' in p.inner_text('#vResult')
  assert p.is_hidden('#vSend')
  tab('Review')
  with p.expect_download() as d:click('vSave')
  r=json.loads(d.value.path().read_text())
  assert r['device']['unchanged'] and r['device']['state']=='verified'
  assert r['device']['reviewRequired'] and r['device']['validationOnly'] and not r['device']['deploymentApproved']
  assert r['device']['fullBaseline']=='3'*64 and r['device']['fullBaseline']!=r['device']['baseline']
  assert r['device']['proposal']==r['tx']['change_report']['sha256']['proposal']
  tab('Config');click('vClear');click('verifyClose');click('chooseDemo')
  p.click('#guideActions .primary');p.click('#guideActions .primary');p.click('#guideActions .primary')
  p.locator('#guideBody button').filter(has_text='Verify changes').click()
  p.fill('#vBatch','modify ltm virtual /Common/test pool /Common/test')
  run()
  assert p.inner_text('#vTx')=='Model passed' and p.inner_text('#vWaf') in ('PASS','REVIEW','FAIL')
  assert p.is_disabled('#vSend') and p.is_disabled('#vSaveUndo') and p.is_disabled('#vSave')
  assert 'No policy attachment was tested' in p.inner_text('#vItems')
  if p.inner_text('#vWaf')!='PASS':assert p.inner_text('#vState')=='Policy needs review'
  tab('Config')
  click('vSample');run();assert p.inner_text('#vWaf')!='No draft'
  assert 'Blocking overrides' in p.inner_text('#vItems') and 'Policy verification scope' in p.inner_text('#vItems')
  assert 'Signature overrides' in p.inner_text('#vItems') and 'URL restrictions' in p.inner_text('#vItems')
  tab('Policy');assert 'name' in json.loads(p.text_content('#vJSON')).get('policy',json.loads(p.text_content('#vJSON')))
  assert not errors,errors
  print('Unified offline batch, risk block, rollback, wizard and authenticated VE fixture passed.')
  b.close()
 finally:
  if os.name=='nt':proc.stdin.close()
  else:proc.terminate()
  proc.wait(timeout=10)
