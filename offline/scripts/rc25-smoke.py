"""Exercise new RC.26 release features offline from a fresh extraction."""
from pathlib import Path
from playwright.sync_api import sync_playwright
import io,os,tarfile,subprocess,json,tempfile,runpy,gzip
tool=os.environ.get("BIGIP_OFFLINE_BIN","bin/linux-x86_64/bigip-offline")
def sample(k):return Path('examples/'+k).read_text()
def archive(entries,fmt=tarfile.PAX_FORMAT):
 buf=io.BytesIO()
 with tarfile.open(fileobj=buf,mode='w',format=fmt) as a:
  for name,raw in entries:
   info=tarfile.TarInfo(name)
   if raw is None:info.type=tarfile.SYMTYPE;info.linkname='skip';a.addfile(info);continue
   data=raw.encode();info.size=len(data);info.mtime=10.1
   a.addfile(info,io.BytesIO(data))
 return buf.getvalue()
def cli(*args):
 r=subprocess.run([tool,*args],capture_output=True)
 assert r.returncode in (0,1,2,3),r.stderr[:120]
 return json.loads(r.stdout)
with tempfile.TemporaryDirectory() as tmp:
 d=Path(tmp);src=d/'lab.ucs';out=d/'exports'
 entries=[('config/bigip.conf',sample('risk.conf')),('config/bigip_base.conf',sample('routes.conf')),('config/partitions/Acme/bigip.conf','ltm pool /Acme/team { }'),('config/ssl/ssl.key/private.key','DO-NOT-EXTRACT')]
 payload=archive(entries)
 src.write_bytes(gzip.compress(payload))
 report=cli('ucs',src,out)
 assert report['status']=='LOADED',report
 assert report['partitions']==['Acme','Common'] and report['objects']==8
 assert {p.name for p in out.iterdir()}=={'bigip.conf','bigip_base.conf'}
 assert all(p.stat().st_mode&0o777==0o600 and 'DO-NOT-EXTRACT' not in p.read_text() for p in out.iterdir())
 assert cli('ucs',src,out)['status']=='ERROR'
 for item in [entries[0],('../config/bigip.conf','test'),('/config/bigip.conf','test'),('config/partitions/B/bigip.conf',None),('config/partitions/B/bigip.conf','ltm pool /Acme/team { }'),('config/partitions/B/bigip.conf','#TMSH-VERSION: 14.1.5\nltm pool /B/team { }')]:
  (d/'bad').write_bytes(archive(entries+[item]))
  assert cli('ucs',d/'bad',d/'badout')['status']=='ERROR' and not (d/'badout').exists()
 for chunk in (b'X'+payload[1:],payload[:4096],gzip.compress(payload)[:-6],b'encrypted'):
  (d/'bad').write_bytes(chunk)
  assert cli('ucs',d/'bad',d/'badout')['status']=='ERROR' and not (d/'badout').exists()
 assert cli('benchmark','examples/benchmark.json','--dry-run')['sent']==0
 print('UCS allowlist, partitions, conflicting versions, unsafe paths, link, corruption and dry run passed.',flush=True)
 pin=runpy.run_path('scripts/review-smoke.py')['demo'](d)
 with sync_playwright() as pw:
  b=pw.chromium.launch(executable_path=os.environ.get('BROWSER'))
  p=b.new_page(viewport={'width':1280,'height':860},offline=True);p.set_default_timeout(6000)
  errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('request',lambda r:errors.append(r.url[:20]) if r.url.startswith(('http:','https:')) else None)
  p.goto(Path('BIG-IP-Offline-RC26.html').resolve().as_uri())
  p.set_input_files('#archive',src)
  p.wait_for_selector('#archiveSummary',state='visible')
  assert '2 partitions' in p.inner_text('#archiveSummary') and '8 objects' in p.inner_text('#meta')
  p.click('#labTab')
  def state(v):
   p.wait_for_selector('#labStatus[data-state="'+v+'"]')
  def download(button):
   with p.expect_download() as item:p.click(button)
   return item.value.path().read_text()
  for op,st in [('recovery','FAIL'),('resilience','REVIEW'),('approval','REVIEW')]:
   p.click('[data-op='+op+']');p.click('#labExample');state(st)
   for w in (320,390,820,1280):
    p.set_viewport_size(dict(width=w,height=860));assert p.evaluate('document.body.scrollWidth<=innerWidth'),(op,w)
   data=json.loads(download('#labExport'))
   if op=='approval':
    assert data['state']=='DRAFT' and 'trust' not in json.loads(download('#saveRequest'))
   else:
    assert data==cli('review','examples/jobs/'+op+'.json')
   if op=='recovery':
    assert download('#saveRecovery')==data['recovery']['script']
    p.fill('#inject','2');p.click('#labRun');state('FAIL')
    assert json.loads(download('#labExport'))['accepted']==1
    p.select_option('#execution','atomic');p.click('#labRun');state('FAIL')
    assert json.loads(download('#labExport'))['recovery']['status']=='DISCARDED'
   if op=='resilience':
    p.fill('#outage','/Common/orders');p.click('#labRun');state('FAIL')
    assert json.loads(download('#labExport'))['eligible_after']==0
  p.click('#labClear')
  for i,(k,path) in enumerate([('base','examples/risk.conf'),('current','examples/risk.conf'),('trust',d/'trust.json'),('package',d/'package.json'),('receipt',d/'receipt.json')]):
   p.set_input_files('#labFile-'+k,path)
   p.locator("#labFields button.link").nth(i).wait_for(state="attached")
  p.fill('#ticket','CHG-025');p.fill('#pinValue',pin);p.click('#labRun');state('PASS')
  assert json.loads(download('#labExport'))['state']=='APPROVED'
  p.fill('#ticket','CHG-026');p.click('#labRun');state('FAIL')
  assert not errors,errors
  print('Offline browser UCS, interruption recovery, member failures, CLI parity, mobile widths and two-key signature verification passed.')
