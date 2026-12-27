"""Run the connected Studio wizard with a private controller and simulated MCP responses."""
from pathlib import Path
import os, secrets, subprocess, tempfile, time
from urllib.request import urlopen
from playwright.sync_api import sync_playwright, expect

root = Path(__file__).resolve().parents[1]
url = 'http://127.0.0.1:18534'
with tempfile.TemporaryDirectory() as directory, sync_playwright() as pw:
    token = secrets.token_hex(32)
    key = Path(directory)/'token'
    key.write_text(token)
    env = dict(os.environ, PORT='18534', STUDIO_LIVE_PLANS='yes', STUDIO_DATA=directory,
               TOKEN_FILE=str(key), BIND='127.0.0.1')
    proc = subprocess.Popen(['node', 'server.mjs'], cwd=root, env=env, stdout=subprocess.DEVNULL)
    try:
        for attempt in range(50):
            assert proc.poll() is None
            try:
                with urlopen(url+'/readyz',timeout=1) as r:
                    if r.status == 200:
                        break
            except OSError:
                time.sleep(.1)
        assert proc.poll() is None
        browser = pw.chromium.launch(executable_path=os.getenv("BROWSER"))
        page = browser.new_page(service_workers='block',viewport={'width':int(os.getenv('TEST_WIDTH','1280')),'height':820})
        page.set_default_timeout(6000)
        errors, calls = [], []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(url)
        # These requests cannot reach the controller without a Studio session.
        assert page.evaluate("""async()=> (await fetch('/api/deployment/status',{
          method:'POST',headers:{'Content-Type':'application/json'},body:'{}'})).status""")==401
        assert page.evaluate("""async()=> (await fetch('/api/deployment/status',{
          method:'POST',headers:{'Content-Type':'application/json',Authorization:'Bearer wrong'},body:'{}'})).status""")==403
        page.click('#access')
        page.fill('#token',token)
        page.click('#connect')
        expect(page.locator('#login')).not_to_be_visible()
        # Never send a device request from the browser test.
        receipt = 'a'*64
        change = 'create ltm node /Common/shop-node address 192.0.2.20'
        def mock(route):
            verb = route.request.url.split('/')[-1]
            assert route.request.headers.get('x-studio-session')
            if verb=='status':
                route.fulfill(json=dict(status='SETUP'))
                return
            if verb=='enroll':
                assert route.request.post_data_json==enrollment
                route.fulfill(json=dict(status='ENROLLED', management=enrollment['management']))
                return
            calls.append((verb,route.request.post_data_json))
            route.fulfill(json=dict(status={'review':'REVIEWED','deploy':'RETAINED','rollback':'RESTORED'}[verb],
                                    management='192.0.2.5',service='192.0.2.10',risks=[],receipt=receipt,
                                    change=calls[0][1]['change'],undo='delete ltm node /Common/shop-node'))
        page.route('**/api/deployment/**',mock)
        page.click('#configure')
        flow = page.locator('#changeFlow')
        def click(name):
            flow.get_by_role('button',name=name,exact=True).click()
        click('Check deployment status')
        expect(flow).to_contain_text('Set up live deployment')
        enrollment=dict(management='192.0.2.5', user='operator', service='192.0.2.10',
                        hostKey='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE1NTU1NTU1NTU1NTU1NTU1NTU1NTU1NTU1NTU1NTU1N',
                        before='a'*64,after='b'*64)
        for label,key in [('Management IPv4 address','management'),('SSH account','user'),
                          ('Service IPv4 address','service'),('OpenSSH public host key','hostKey'),
                          ('Expected SHA-256 before deployment','before'),('Expected SHA-256 after deployment','after')]:
            flow.get_by_label(label,exact=True).fill(enrollment[key])
        assert flow.evaluate('d=>d.scrollWidth<=d.clientWidth')
        flow.get_by_label('OpenSSH public host key').fill('invalid')
        click('Enroll this BIG-IP')
        expect(flow).to_contain_text('Paste the public host key')
        flow.get_by_label('OpenSSH public host key').fill(enrollment['hostKey'])
        click('Enroll this BIG-IP')
        expect(flow).to_contain_text('Enrolled 192.0.2.5')
        flow.locator('.taskChoices button').filter(has_text='Publish an application').click()
        for k,v in [('Application name','shop'),('Virtual server IPv4','192.0.2.10'),('Backend IPv4','192.0.2.20')]:
            flow.get_by_label(k,exact=True).fill(v)
        click('Review change')
        click('Verify offline')
        expect(flow.locator('#ruleReport')).to_contain_text('Offline rules passed')
        assert calls == []
        click('Check on enrolled BIG-IP')
        expect(flow).to_contain_text('Ready for live approval')
        assert flow.evaluate('d=>d.scrollWidth<=d.clientWidth')
        assert set(calls[0][1])=={'change'} and calls[0][1]['change'].splitlines()[0]==change
        click('Approve and deploy to 192.0.2.5')
        expect(flow).to_contain_text('Running configuration changed')
        click('Roll back on 192.0.2.5')
        expect(flow).to_contain_text('Configuration and service restored')
        assert calls[1:]==[(v,{'receipt':receipt}) for v in ['deploy','rollback']]
        page.keyboard.press('Escape')
        page.click('#openVerify')
        page.locator('#vFile').set_input_files({'name':'shop.conf','mimeType':'text/plain',
            'buffer':b'#TMSH-VERSION: 17.5.1.6\nsys global-settings { hostname shop.invalid }\n'})
        expect(page.locator('#vBaseline')).to_contain_text('shop.conf')
        page.locator('#vBatch').fill(change)
        page.click('#vRun')
        live=page.locator('#vItems').get_by_role('button',name='Check on enrolled BIG-IP')
        expect(live).to_be_visible()
        live.click()
        expect(page.locator('#vItems')).to_contain_text('Proposal changed')
        # A receipt for another proposal must never create a deploy control.
        assert calls[-1]==('review',{'change':change})
        expect(page.locator('#vItems').get_by_role('button',name='Approve and deploy to 192.0.2.5')).to_have_count(0)
        page.click('#verifyClose')
        page.click('#startApp')
        app=page.locator('#applicationDialog')
        def app_click(label):
            app.get_by_role('button',name=label,exact=True).click()
        app.get_by_label('Application name',exact=True).fill('shop')
        app.get_by_label('Application type',exact=True).select_option('TCP')
        app_click('Continue to connectivity')
        app.get_by_label('Virtual server IPv4',exact=True).fill('192.0.2.10')
        app.get_by_label('Backend 1 IPv4',exact=True).fill('192.0.2.20')
        app.get_by_label('Health monitor',exact=True).select_option('none')
        app_click('Continue to security')
        app_click('Continue to delivery')
        app.get_by_label('Strategy',exact=True).select_option('Single device')
        app.get_by_label('Management IPv4',exact=True).fill('192.0.2.6')
        app_click('Continue to verify')
        app_click('Verify offline')
        app_click('Check on enrolled BIG-IP')
        expect(app).to_contain_text('different BIG-IP')
        expect(app.get_by_role('button',name='Approve and deploy to 192.0.2.5')).to_have_count(0)
        assert calls[-1]==calls[0]
        assert not errors,errors
        browser.close()
        print('PASS Chrome wizard, real WASM, authenticated session and simulated MCP response sequence')
    finally:
        proc.terminate()
        proc.wait(timeout=10)
