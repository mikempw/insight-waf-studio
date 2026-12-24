"""Check paired corrections offline with the real editor and both WASM workers."""
import os
from http.server import ThreadingHTTPServer
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

Assets = run_path(str(Path(__file__).with_name('rc88-generator-browser.py')))['Assets']


def exercise(browser, origin, width):
    page = browser.new_page(viewport={'width': width, 'height': 850}, service_workers='block')
    page.set_default_timeout(8000)
    errors = []
    page.on('pageerror', lambda err: errors.append(str(err)))
    page.goto(origin)
    at = page.locator
    if not at('#verifyDialog').is_visible():
        at('#openVerify').click()
    at('#vFormat').select_option('merge')
    at('#vTripleBuilder > summary').click()
    expect(at('#vTripleCase option')).to_have_count(54)
    at('#vTripleFamily').select_option('asm')
    expect(at('#vTripleCase option')).to_have_count(9)
    at('#vTripleCase').select_option('0')
    at('#vTripleVariant').select_option('control')
    at('#vTripleProfile').select_option('apm,ltm')
    expect(at('#vTripleRemedy')).to_contain_text('301')
    assert at('#vTripleDrafts').evaluate('e=>e.scrollWidth<=e.clientWidth+1')
    at('#vTripleGenerate').click()
    expect(at('#vReview')).to_be_visible()
    expect(at('#vItems')).to_contain_text('Rejected by MCPD')
    expect(at('#vSend')).to_be_disabled()
    at('[data-v=vConfig]').click()
    prior = at('#vMerge').input_value()
    assert '4095' in prior
    page.once('dialog', lambda d: d.dismiss())
    at('#vTripleFix').click()
    expect(at('#vMerge')).to_have_value(prior)
    expect(at('#vTripleVariant')).to_have_value('control')
    page.once('dialog', lambda d: d.accept())
    at('#vTripleFix').click()
    expect(at('#vReview')).to_be_visible()
    expect(at('#vItems')).to_contain_text('Accepted by the lab VE')
    expect(at('#vItems')).not_to_contain_text('Rejected by MCPD')
    expect(at('#vSend')).to_be_disabled()
    at('[data-v=vConfig]').click()
    expect(at('#vMerge')).to_have_value(prior.replace('4095', '301'))
    expect(at('#vBaseline')).to_contain_text('APM + LTM')
    at('#vTripleCase').select_option('37')
    at('#vTripleVariant').select_option('control')
    expect(at('#vTripleRemedy')).to_contain_text('omits LDAP')
    assert not errors, errors
    page.close()
    print(width, 'passed triple preview, repair, cancellation and scope guidance', flush=True)


if __name__ == '__main__':
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as pw:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            browser = pw.chromium.launch(executable_path=os.environ['BROWSER'])
            for width in (320, 375, 1280):
                exercise(browser, f'http://127.0.0.1:{server.server_port}/', width)
            browser.close()
        finally:
            server.shutdown()
