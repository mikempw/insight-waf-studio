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
        page = browser.new_page(service_workers='block')
        page.set_default_timeout(6000)
        errors, calls = [], []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(url)
        page.click('#access')
        page.fill('#token',token)
        page.click('#connect')
        expect(page.locator('#login')).not_to_be_visible()
        # Never send a device request from the browser test.
        receipt = 'a'*64
        change = 'create ltm node /Common/shop-node address 192.0.2.20'
        def mock(route):
            verb = route.request.url.split('/')[-1]
            calls.append((verb,route.request.post_data_json))
            assert route.request.headers.get('x-studio-session')
            route.fulfill(json=dict(status={'review':'REVIEWED','deploy':'RETAINED','rollback':'RESTORED'}[verb],
                                    management='192.0.2.5',service='192.0.2.10',risks=[],receipt=receipt,
                                    change=calls[0][1]['change'],undo='delete ltm node /Common/shop-node'))
        page.route('**/api/deployment/**',mock)
        page.click('#configure')
        flow = page.locator('#changeFlow')
        def click(name):
            flow.get_by_role('button',name=name,exact=True).click()
        flow.locator('.taskChoices button').filter(has_text='Publish an application').click()
        for k,v in [('Application name','shop'),('Virtual server IPv4','192.0.2.10'),('Backend IPv4','192.0.2.20')]:
            flow.get_by_label(k,exact=True).fill(v)
        click('Review change')
        click('Verify offline')
        expect(flow.locator('#ruleReport')).to_contain_text('Offline rules passed')
        assert calls == []
        click('Check on enrolled BIG-IP')
        expect(flow).to_contain_text('Ready for live approval')
        assert set(calls[0][1])=={'change'} and calls[0][1]['change'].splitlines()[0]==change
        click('Approve and deploy to 192.0.2.5')
        expect(flow).to_contain_text('Running configuration changed')
        click('Roll back on 192.0.2.5')
        expect(flow).to_contain_text('Configuration and service restored')
        assert calls[1:]==[(v,{'receipt':receipt}) for v in ['deploy','rollback']]
        assert not errors,errors
        browser.close()
        print('PASS Chrome wizard, real WASM, authenticated session and simulated MCP response sequence')
    finally:
        proc.terminate()
        proc.wait(timeout=10)
