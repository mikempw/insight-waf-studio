"""Offline UI parity with the bundled CLI. Run from the extracted directory."""
import json,os,subprocess
from pathlib import Path
from playwright.sync_api import sync_playwright
tool='bin/linux-x86_64/bigip-offline'
def cli(job):
 r=subprocess.run([tool,'review','-'],input=json.dumps(job).encode(),capture_output=True)
 return json.loads(r.stdout)
def sample(name):
 return Path('examples/'+name).read_text()
with sync_playwright() as pw:
 browser=pw.chromium.launch(executable_path=os.environ.get('BROWSER'))
 p=browser.new_page(viewport={'width':1280,'height':900},offline=True)
 p.set_default_timeout(10000)
 errors=[];p.on('pageerror',lambda e:errors.append(str(e)))
 p.on('request',lambda r:errors.append(r.url[:24]) if r.url.startswith(('http:','https:')) else None)
 p.goto(Path('BIG-IP-Offline-RC26.html').resolve().as_uri())
 def download(button):
  with p.expect_download() as f:p.click(button)
  return json.loads(f.value.path().read_text())
 def result(state):
  p.wait_for_selector('#labStatus[data-state="'+state+'"]')
  return download('#labExport')
 p.click('#labTab')
 for op,status in [('preflight','FAIL'),('postchange','REVIEW'),('compatibility','REVIEW'),('ha','REVIEW'),('parity','REVIEW')]:
  p.click('#labClear');p.click('[data-op='+op+']');p.click('#labExample')
  r=result(status)
  if op=='preflight':assert r['conflict_count']==2 and r['decision']=='BLOCK'
  if op=='postchange':assert r['matches_expected'] and r['rollback_verified']
  if op=='compatibility':
   assert r==cli(dict(operation=op,base=sample('versions.conf'),targets='12.0,13.1,14.0,17.5.1.6'))
   assert 'POLICY_SHADOW' in r['common_codes'] and 'VERSION_IRULE' in r['releases'][0]['codes']
  if op=='ha':assert r==cli(dict(operation=op,base=sample('ha-a.conf'),peer=sample('ha-b.conf')))
  if op=='parity':
   assert r==cli(dict(operation=op,cases=json.loads(sample('parity.json'))))
   assert r['device']['agreement_percent'] is None and r['fixture']['excluded']==1
  for width in [320,390,820,1280]:
   p.set_viewport_size(dict(width=width,height=840));assert p.evaluate("document.body.scrollWidth<=innerWidth")
  print(op,status,flush=True)
 p.click('#configTab');p.select_option('#demoType','risk');p.click('#demo');p.click('#makeBundle')
 p.wait_for_selector('#bundlePin')
 pin=p.input_value('#bundlePin');packet=download('#bundleSave')
 assert len(pin)==64 and packet['plan']['rollback']==sample('risk-rollback.tmsh')
 p.click('#bundleOpen');p.set_input_files('#labFile-current','examples/risk.conf')
 p.get_by_text('risk.conf',exact=True).first.wait_for()
 p.click('#labRun')
 job=dict(operation='preflight',base=sample('risk.conf'),current=sample('risk.conf'),package=packet,pin=pin)
 assert result('REVIEW')==cli(job)
 p.fill('#pinValue','0'*64);assert p.is_disabled('#labExport')
 p.click('#labRun');assert result('FAIL')['decision']=='BLOCK'
 p.click('#labClear');p.set_input_files('#labFile-base','examples/risk.conf')
 p.locator('#labFields').get_by_text('risk.conf',exact=True).first.wait_for()
 p.set_input_files('#labFile-current','examples/risk.conf')
 p.locator("#labFields button.link").nth(1).wait_for(state="attached")
 p.set_input_files('#labFile-package',dict(name='saved.json',mimeType='application/json',buffer=json.dumps(packet).encode()))
 p.get_by_text('saved.json',exact=True).wait_for();p.fill('#pinValue',pin);p.click('#labRun');assert result('REVIEW')==cli(job)
 assert not errors,errors
 print('Saved package reimport, bad pin, full report parity and mobile viewport checks passed')
