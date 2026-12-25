"""Exercise an edited deployment draft without claiming paired results."""
import os
from http.server import ThreadingHTTPServer
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

fixtures = run_path(str(Path(__file__).with_name('rc91-matrix-browser.py')))
Assets, replace_draft = fixtures['Assets'], fixtures['replace_draft']


def exercise(browser, origin, width):
    page = browser.new_page(viewport={'width': width, 'height': 850}, service_workers='block')
    page.set_default_timeout(8000)
    errors = []
    page.on('pageerror', lambda e: errors.append(str(e)))
    page.goto(origin)
    at = page.locator
    if not at('#verifyDialog').is_visible():
        at('#openVerify').click()
    batch, review = at('#vBatch'), at('#vItems')
    original = ('create ltm node /Common/shop_api address 192.0.2.216\n'
                'create ltm pool /Common/shop_origins members add { /Common/shop_api:9443 }\n'
                'create ltm virtual /Common/shop_https destination /Common/198.51.100.220:8443 '
                'ip-protocol tcp pool /Common/shop_origins profiles add { /Common/tcp '
                '/Common/clientssl { context clientside } /Common/http { context all } '
                '/Common/serverssl { context serverside } } source-address-translation { type automap }')
    fixed = original.replace('/Common/tcp ', '/Common/tcp { context all } ')
    for use_file in (False, True):
        at('#vClear').click()
        if use_file:
            at('#vFile').set_input_files({'name': 'bigip.conf', 'mimeType': 'text/plain',
                'buffer': b'#TMSH-VERSION: 17.5.1.6\nsys global-settings { hostname shop.example.invalid }\n'})
            expect(at('#vBaseline')).to_contain_text('bigip.conf')
        batch.fill(original)
        at('#vRun').click()
        panel = at('#vProfileFix')
        expect(panel).to_be_visible()
        expect(panel).to_contain_text('No appliance result')
        expect(review).not_to_contain_text('Both lab VEs')
        expect(at('#vSend')).to_be_disabled()
        assert panel.evaluate('el=>el.scrollWidth<=el.clientWidth+1')
        replace_draft(page, panel.locator('button'), False)
        expect(batch).to_have_value(original)
        replace_draft(page, panel.locator('button'), True)
        expect(batch).to_have_value(fixed)
        expect(panel).to_have_count(0)
        expect(review).to_contain_text('The model predicts possible acceptance.')
        expect(review).not_to_contain_text('Both lab VEs')
        at('[data-v=vConfig]').click()
    assert not errors, errors
    page.close()
    print(width, 'passed modeled profile corrections with and without a baseline', flush=True)


if __name__ == '__main__':
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as pw:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            browser = pw.chromium.launch(executable_path=os.environ['BROWSER'])
            for size in (320, 1280):
                exercise(browser, f'http://127.0.0.1:{server.server_port}/', size)
            browser.close()
        finally:
            server.shutdown()
