"""Exercise the real worker, file import and all three views without device access."""
from pathlib import Path
from playwright.sync_api import sync_playwright, expect
import os, subprocess, tempfile, time, json
from urllib.request import urlopen

root = Path(__file__).resolve().parents[1]
out = os.getenv('STUDIO_CAPTURE_DIR')
if out:
    Path(out).mkdir(exist_ok=True, parents=True)
url = os.getenv('APPLICATION_TEST_URL', 'http://127.0.0.1:18084/')
with tempfile.TemporaryDirectory() as tmp, sync_playwright() as pw:
    proc = None
    if not os.getenv('APPLICATION_TEST_URL'):
        package = Path(tmp)/'Offline.mjs'
        subprocess.run(['node', 'scripts/rc88-offline-build.mjs', str(package)], check=True, cwd=root)
        proc = subprocess.Popen(['node', str(package), '18084'], cwd=tmp, stdout=subprocess.DEVNULL)
        for i in range(60):
            assert proc.poll() is None
            try:
                with urlopen(url,timeout=1):
                    break
            except OSError:
                time.sleep(.1)
    try:
        b = pw.chromium.launch(executable_path=os.getenv('BROWSER'))
        for width,height in [(1440,1040),(390,844)]:
            p = b.new_page(viewport={'width':width,'height':height},service_workers='block')
            p.set_default_timeout(5500)
            failures=[]
            p.on('pageerror',lambda e:failures.append(str(e)))
            p.route('**/*',lambda r:r.continue_() if r.request.method=='GET' and r.request.url.startswith(url) else r.abort())
            p.goto(url)
            dialog=p.locator('#applicationDialog')
            def shot(name):
                if dialog.is_visible():
                    assert dialog.evaluate('e=>e.scrollWidth<=e.clientWidth+1 && e.querySelector(".appBody").scrollWidth<=e.querySelector(".appBody").clientWidth+1'),name
                if out:
                    p.mouse.move(1,1)
                    p.screenshot(path=str(Path(out)/(str(width)+'-'+name+'.png')),animations='disabled',caret='hide')
            def click(name):
                dialog.get_by_role('button',name=name,exact=True).click()
            def entry(label):
                return dialog.get_by_label(label,exact=True)
            def advance():
                for step in ('security','delivery','verify'):
                    click('Continue to '+step)
                click('Verify offline')
            shot('01-home')
            p.click('#startApp')
            entry('Application name').fill('store')
            entry('Application owner (optional)').fill('Commerce team')
            entry('Hostname (optional)').fill('store.example.com')
            shot('02-application')
            click('Continue to connectivity')
            entry('Virtual server IPv4').fill('192.0.2.10')
            entry('Backend 1 IPv4').fill('192.0.2.10')
            click('Continue to security')
            expect(dialog).to_contain_text('different address')
            entry('Backend 1 IPv4').fill('192.0.2.21')
            click('Technical')
            click('Back')
            expect(entry('Application owner (optional)')).to_have_value('Commerce team')
            click('Continue to connectivity')
            advance()
            expect(dialog).to_contain_text('SINGLE_BACKEND')
            click('Fix redundancy')
            entry('Backend 2 IPv4').fill('192.0.2.22')
            click('Expert')
            expect(entry('Backend 1 IPv4')).to_have_value('192.0.2.21')
            shot('03-backends')
            click('Continue to security')
            entry('Enable client TLS').check()
            entry('WAF policy').check()
            shot('04-security')
            click('Continue to delivery')
            entry('Prepare a Git review').check()
            entry('HTTPS repository URL').fill('https://example.org/team/store')
            shot('05-delivery')
            click('Continue to verify')
            click('Verify offline')
            expect(dialog).to_contain_text('Pending security work')
            expect(dialog).to_contain_text('Review required')
            expect(dialog.get_by_role('button',name='Review simulation')).to_have_count(0)
            click('Review protections')
            entry('WAF policy').uncheck()
            click('Continue to delivery')
            expect(entry('HTTPS repository URL')).to_have_value('https://example.org/team/store')
            entry('Prepare a Git review').uncheck()
            click('Continue to verify')
            click('Guided')
            shot('06-topology')
            click('Verify offline')
            expect(dialog).to_contain_text('Offline review passed')
            expect(dialog).to_contain_text('Reached /Common/store-pool')
            shot('07-verified')
            click('Review simulation')
            click('Approve simulation')
            expect(dialog).to_contain_text('Simulation complete')
            shot('08-complete')
            with p.expect_download() as pending:
                click('Export review plan')
            data=json.loads(Path(pending.value.path()).read_text())
            assert data['simulationComplete'] and not data['authorized'] and data['offline']['rollbackVerified']
            assert data['request']['port']==443 and 'example.org' not in json.dumps(data)
            click('Finish')
            p.click('#startApp')
            click('Back')
            click('Back')
            click('Continue to verify')
            click('Back')
            entry('Strategy').select_option('Single device')
            for text in ('HTTP listener profile', 'multiple backends', 'health monitor'):
                expect(dialog).to_contain_text(text)
            entry('Management IPv4').fill('192.0.2.55')
            click('Continue to verify')
            expect(dialog.get_by_role('button',name='Verify offline')).to_be_visible()
            expect(dialog).not_to_contain_text('Offline review passed')
            click('Verify offline')
            expect(dialog).to_contain_text('Live deployment is unavailable for this plan.')
            expect(dialog).to_contain_text('Keep the protections and redundancy')
            expect(dialog.get_by_role('button',name='Check on enrolled BIG-IP')).to_have_count(0)
            click('Back to Studio')
            p.click('#importApp')
            click('Explore sample inventory')
            expect(dialog).to_contain_text('/Common/shop-vs')
            shot('09-inventory')
            click('Compare configurations')
            new=b'#TMSH-VERSION: 17.5.1.6\nltm virtual /Common/shop-vs { destination /Common/192.0.2.40:80 ip-protocol tcp }\n'
            entry('Proposed configuration').set_input_files({'name':'proposed.conf','mimeType':'text/plain','buffer':new})
            expect(dialog).to_contain_text('Changed')
            shot('10-compare')
            click('Browse original')
            p.once('dialog',lambda prompt:prompt.accept())
            click('Add backend')
            entry('Backend 1 IPv4').fill('192.0.2.33')
            advance()
            expect(dialog).to_contain_text('Offline review passed')
            click('Review simulation')
            expect(dialog).to_contain_text('replace-all-with')
            shot('11-modify')
            assert not failures,failures
            p.close()
            print('PASS',width,'application, views, input correction, rollback, approval, inventory, diff, member add')
        b.close()
    finally:
        if proc:
            proc.terminate()
            proc.wait(timeout=5)
