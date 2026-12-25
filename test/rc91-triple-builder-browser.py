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
    expect(at('#vTripleCase option')).to_have_count(816)
    at('#vTripleFamily').select_option('asm')
    expect(at('#vTripleCase option')).to_have_count(136)
    at('#vTripleFamily2').select_option('pem')
    expect(at('#vTripleCase option')).to_have_count(16)
    expect(at('#vTripleFamily3 option[value=asm]')).to_have_js_property('disabled', True)
    at('#vTripleFamily3').select_option('sys')
    expect(at('#vTripleCase option')).to_have_count(1)
    expect(at('#vTripleCount')).to_have_text('1 matching example')
    at('#vTripleVariant').select_option('control')
    expect(at('#vTripleFix')).to_have_text('Remove extra TLS example and verify')
    at('#vTripleClear').click()
    expect(at('#vTripleCase option')).to_have_count(816)
    expect(at('#vTripleFix')).to_have_text('Remove extra TLS example and verify')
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
    expect(at('#vTripleNote')).to_contain_text('LDAP server')
    at('#vTripleVariant').select_option('standard')
    expect(at('#vTripleNote')).to_contain_text('URL filter')
    expect(at('#vTripleNote')).not_to_contain_text('LDAP server')
    # Both VEs refused the missing pool in triples/21 but reported
    # different first errors. A strict failure must preserve both codes.
    at('#vTripleCase').select_option('10')
    at('#vTripleVariant').select_option('control')
    for profile, code, peer in [('apm,ltm', '01020056', '01020036'),
                                ('asm,ltm', '01020036', '01020056')]:
        at('#vTripleProfile').select_option(profile)
        expect(at('#vItems')).to_be_empty()
        page.once('dialog', lambda d: d.accept())
        at('#vTripleGenerate').click()
        expect(at('#vReview')).to_be_visible()
        expect(at('#vTx')).to_have_text('FAIL')
        expect(at('#vState')).to_have_text('Change blocked')
        expect(at('#vBack')).to_have_text('Blocked')
        expect(at('#vItems')).to_contain_text('Rejected by MCPD ('+code+')')
        expect(at('#vItems')).to_contain_text('The other VE rejected the same missing pool with '+peer)
        expect(at('#vItems').get_by_role('button', name='Rehearse rollback offline')).to_have_count(0)
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vSend')).to_be_disabled()
        at('[data-v=vConfig]').click()
    at('#vTripleCase').select_option('815')
    at('#vTripleVariant').select_option('standard')
    assert at('#vTripleDrafts').evaluate('e=>e.scrollWidth<=e.clientWidth+1')
    # Last entry in the sixth batch. Check both verdicts on the other
    # profile and require a fresh rehearsal on the accepted reference.
    at('#vTripleProfile').select_option('asm,ltm')
    at('#vTripleVariant').select_option('control')
    page.once('dialog', lambda d: d.accept())
    at('#vTripleGenerate').click()
    expect(at('#vReview')).to_be_visible()
    expect(at('#vItems')).to_contain_text('Rejected by MCPD')
    expect(at('#vItems')).to_contain_text('01070734')
    expect(at('#vTx')).to_have_text('FAIL')
    expect(at('#vBack')).to_have_text('Blocked')
    expect(at('#vSaveUndo')).to_be_disabled()
    expect(at('#vSend')).to_be_disabled()
    at('[data-v=vConfig]').click()
    page.once('dialog', lambda d: d.accept())
    at('#vTripleFix').click()
    expect(at('#vReview')).to_be_visible()
    expect(at('#vItems')).to_contain_text('Accepted by the lab VE')
    expect(at('#vItems')).not_to_contain_text('01070734')
    expect(at('#vTx')).to_have_text('REVIEW')
    expect(at('#vBack')).to_have_text('Blocked')
    at('#vItems').get_by_role('button', name='Rehearse rollback offline').click()
    expect(at('#vItems')).to_contain_text('An incomplete inverse failed as expected.')
    expect(at('#vItems')).to_contain_text('live rollback is unverified')
    expect(at('#vSend')).to_be_disabled()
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
