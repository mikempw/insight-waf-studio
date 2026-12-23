"""Exercise the dashboard and file-only recorder with synthetic inputs."""
import json,os,subprocess
from pathlib import Path
from playwright.sync_api import sync_playwright
cli='bin/linux-x86_64/bigip-offline'
def invoke(*args,rc):
 r=subprocess.run([cli,*args],capture_output=True)
 assert r.returncode==rc,(r.returncode,r.stdout[:210])
 return json.loads(r.stdout)
fixture='examples/fixture-recording.json'
m='examples/benchmark.json'
a=invoke('benchmark',m,'--dry-run',rc=2)
assert a['sent']==0 and len(a['cases'])==3 and a['cases'][2]['rollback']=='VERIFIED'
r=invoke('benchmark',m,'--replay',fixture,rc=2)
assert r['device']['decisive']==0 and r['fixture']['decisive']==3
assert r['sent']==0 and len(r['by_mode'])==2 and r['native_verified']==False
assert invoke('synthetic','10000','--case','10000',rc=0)['operation']=='verify'
with sync_playwright() as pw:
 b=pw.chromium.launch(executable_path=os.environ.get('BROWSER'))
 p=b.new_page(offline=True,viewport={'width':1280,'height':910});p.set_default_timeout(7000)
 errors=[]
 p.on('pageerror',lambda e:errors.append(str(e)))
 p.on('request',lambda r:errors.append(r.url[:20]) if r.url.startswith(('http:','https:')) else None)
 p.goto(Path('BIG-IP-Offline-RC26.html').resolve().as_uri())
 p.click('#labTab');p.click('[data-op=playback]');p.click('#labExample')
 p.wait_for_selector('#labStatus[data-state=REVIEW]')
 assert 'Unmeasured' in p.inner_text('#labResult')
 with p.expect_download() as d:p.click('#labExport')
 assert json.loads(d.value.path().read_text())==r
 for w in (320,390,820,1280):
  p.set_viewport_size(dict(width=w,height=910))
  assert p.evaluate('document.body.scrollWidth<=innerWidth'),w
 if os.environ.get('SHOT'):p.screenshot(path=os.environ['SHOT'])
 p.select_option('#caseFilter','diff')
 assert 'No matching cases' in p.inner_text('#labResult')
 p.click('#labClear');p.set_input_files('#labFile-manifest',m)
 p.locator('#labFields button.link').first.wait_for(state='attached')
 bad=json.loads(Path(fixture).read_text());bad['recording']['build']='changed'
 p.set_input_files('#labFile-report',dict(name='tampered.json',mimeType='application/json',buffer=json.dumps(bad).encode()))
 p.get_by_text('tampered.json',exact=True).wait_for()
 p.click('#labRun');p.wait_for_selector('#labStatus[data-state=ERROR]')
 p.set_input_files('#labFile-report',fixture)
 p.get_by_text('fixture-recording.json',exact=True).wait_for()
 p.click('#labRun');p.wait_for_selector('#labStatus[data-state=REVIEW]')
 assert not errors,errors
 print('Recording replay, corruption rejection, fixture isolation, browser / CLI agreement, filters and mobile checks passed.')
import tempfile,hashlib,sys
with tempfile.TemporaryDirectory() as tmp:
 d=Path(tmp)
 doc=json.loads(Path(m).read_text())
 (d/'base').write_bytes(doc['base'].encode())
 (d/'change').write_text(doc['cases'][2]['change'])
 s=subprocess.run([sys.executable,'scripts/make-benchmark.py',d/'base',doc['target'],d/'preview','--case','transaction','PASS',d/'change'],capture_output=True)
 assert s.returncode==2 and json.loads(s.stdout)['sent']==0
 digest=hashlib.sha256(doc['base'].encode()).hexdigest()
 profile=dict(schema='bigip-offline/lab-v1',target=doc['target'],build='0.0.1',ltm_level='nominal',ha='Standalone',permission_probe='read-and-discard',account_sha256=digest,running_sha256=digest,ltm_sha256=digest)
 (d/'profile').write_text(json.dumps(dict(profile=profile)))
 assert invoke('benchmark',d/'preview','--dry-run','--profile',d/'profile',rc=2)['local_exports_match_profile']
 profile['ltm_sha256']='0'*64
 (d/'profile').write_text(json.dumps(dict(profile=profile)))
 assert invoke('benchmark',d/'preview','--dry-run','--profile',d/'profile',rc=3)['status']=='ERROR'
 print('Offline manifest builder and saved profile checks passed.')
