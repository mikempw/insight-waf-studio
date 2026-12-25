"""Client SSL inheritance remains a separate lab comparison, never an edit."""
import os
from http.server import ThreadingHTTPServer
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

Assets = run_path(str(Path(__file__).with_name('rc88-generator-browser.py')))['Assets']
ORIGINAL = 'ltm profile client-ssl /Common/edge91_ssl { cert /Common/edge91_absent.crt defaults-from /Common/clientssl }\n'
INHERIT = 'ltm profile client-ssl /Common/edge91_ssl { defaults-from /Common/clientssl }\n'


def exercise(browser, origin, width):
    page = browser.new_page(viewport={'width': width, 'height': 850}, service_workers='block')
    page.set_default_timeout(10000)
    errors = []
    page.on('pageerror', lambda err: errors.append(str(err)))
    page.on('dialog', lambda dialog: dialog.accept())
    page.goto(origin)
    at = page.locator
    if not at('#verifyDialog').is_visible():
        at('#openVerify').click()
    at('#vFormat').select_option('merge')
    panel = at('#vItems > div').filter(has_text='Client SSL inheritance comparison')
    for profile in ['asm,ltm', 'apm,ltm']:
        if not at('#vLabProfile').is_visible():
            at('#vLabBaseline > summary').click()
        at('#vLabProfile').select_option(profile)
        at('#vUseLab').click()
        at('#vMerge').fill(ORIGINAL)
        at('#vRun').click()
        expect(at('#vReview')).to_be_visible()
        expect(at('#vState')).to_have_text('Change blocked')
        expect(at('#vItems')).to_contain_text('SSL_PAIR')
        expect(at('#vItems')).to_contain_text('UNRESOLVED')
        expect(panel).to_contain_text('a valid certificate and its matching key')
        expect(panel).to_contain_text('Both lab VEs accepted the alternative for configuration validation only.')
        panel.locator('summary').click()
        assert panel.locator('pre').text_content() == INHERIT
        assert panel.evaluate('el=>el.scrollWidth<=el.clientWidth+1')
        panel.get_by_role('button', name='Check alternative offline').click()
        expect(panel).to_contain_text('Alternative only · Accepted by the lab VE')
        expect(panel).to_contain_text('with '+profile.upper())
        expect(panel).to_contain_text('The inverse restored the modeled baseline.')
        expect(panel).to_contain_text('The original proposal is unchanged.')
        expect(at('#vState')).to_have_text('Change blocked')
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vSendBox')).to_be_hidden()
        at('[data-v="vConfig"]').click()
        assert at('#vMerge').input_value() == ORIGINAL
        at('#vMerge').fill(ORIGINAL.replace('edge91_', 'customer_'))
        expect(panel).to_have_count(0)
        at('#vRun').click()
        expect(at('#vReview')).to_be_visible()
        expect(at('#vState')).to_have_text('Change blocked')
        expect(panel).to_have_count(0)
        expect(at('#vSaveUndo')).to_be_disabled()
        at('[data-v="vConfig"]').click()
    assert not errors, errors
    page.close()
    print(width, 'both Client SSL comparisons and edited proposal holds passed', flush=True)


if __name__ == '__main__':
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as pw:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            browser = pw.chromium.launch(executable_path=os.environ['BROWSER'])
            for width in (320, 1280):
                exercise(browser, f'http://127.0.0.1:{server.server_port}/', width)
            browser.close()
        finally:
            server.shutdown()
