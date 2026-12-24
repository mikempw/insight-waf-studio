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
    at('#vPairBuilder > summary').click()
    expect(at('#vPairFix')).to_be_hidden()
    at('#vPairProfile').select_option('apm,ltm')
    at('#vPairPrefix').fill('west_1')
    at('#vPairVariant').select_option('controls')
    expect(at('#vPairFix')).to_have_text('Correct and verify offline')
    expect(at('#vPairRemedy')).to_contain_text('/Common/west_1_pool')
    at('#vPairCorrection summary').click()
    expect(at('#vPairBefore')).to_contain_text('pool /Common/west_1_missing')
    expect(at('#vPairAfter')).to_contain_text('pool /Common/west_1_pool')
    assert at('#vPairDrafts').evaluate('el=>el.scrollWidth<=el.clientWidth+1')

    # Existing editor work survives cancellation. Only the confirmed example
    # is checked. The unrelated customer text is never patched or sent.
    edited = 'ltm node /Common/current { address 192.0.2.92 }\n'
    at('#vMerge').fill(edited)
    prompts = []

    def answer(dialog, accepted):
        prompts.append((dialog.type, dialog.message))
        dialog.accept() if accepted else dialog.dismiss()

    def confirm(accepted):
        page.once('dialog', lambda dialog: answer(dialog, accepted))
        at('#vPairFix').click()

    confirm(False)
    expect(at('#vMerge')).to_have_value(edited)
    expect(at('#vPairVariant')).to_have_value('controls')
    expect(at('#vPairFix')).to_be_enabled()
    expect(at('#vPairAfter')).to_contain_text('/Common/west_1_pool')
    confirm(True)
    assert len(prompts) == 2
    assert all(kind == 'confirm' and 'Replace' in msg for kind, msg in prompts)

    def result():
        expect(at('#vReview')).to_be_visible()
        expect(at('#vPairVariant')).to_have_value('pairs')
        expect(at('#vItems')).not_to_contain_text('Verification stopped')
        expect(at('#vItems')).not_to_contain_text('Accepted by the lab VE')
        expect(at('#vSend')).to_be_disabled()
        at('[data-v=vConfig]').click()
        expect(at('#vPairFix')).to_be_hidden()
        expect(at('#vPairProfile')).to_have_value('apm,ltm')
        expect(at('#vPairPrefix')).to_have_value('west_1')
        expect(at('#vBaseline')).to_contain_text('APM + LTM')
        return at('#vMerge').input_value()

    fixed = result()
    assert '/Common/west_1_pool' in fixed and '/Common/west_1_waf' in fixed
    assert '_missing' not in fixed and '/Common/current' not in fixed

    # Analytics control has no prefixed objects. Its alternative does.
    at('#vPairFirst').select_option('avr')
    at('#vPairSecond').select_option('auth')
    at('#vPairVariant').select_option('controls')
    expect(at('#vPairFix')).to_have_text('Verify standard example instead')
    expect(at('#vPairRemedy')).to_contain_text('omits the global export setting')
    expect(at('#vPairPrefix')).to_be_visible()
    at('#vPairPrefix').fill('bad/name')
    expect(at('#vPairGenerate')).to_be_disabled()
    expect(at('#vPairFix')).to_be_hidden()
    expect(at('#vPairAfter')).to_be_empty()
    at('#vPairPrefix').fill('west_1')
    confirm(True)
    fixed = result()
    assert '/Common/west_1_avr' in fixed and 'offbox-protocol' not in fixed

    # A shared TLS test control is removed without changing the two selected
    # declarations. Empty replacement blocks must not leave stale previews.
    at('#vPairFirst').select_option('asm')
    at('#vPairSecond').select_option('sslo')
    at('#vPairVariant').select_option('controls')
    expect(at('#vPairFix')).to_have_text('Remove extra TLS example and verify')
    expect(at('#vPairBefore')).to_contain_text('west_1_missing')
    expect(at('#vPairAfter')).to_be_empty()
    confirm(True)
    fixed = result()
    assert 'client-ssl' not in fixed and 'west_1_waf' in fixed and 'sys provision sslo' in fixed
    assert len(prompts) == 4
    assert not errors, errors
    page.close()
    print(width, 'passed direct repair, alternate example, TLS removal and confirmation checks', flush=True)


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
