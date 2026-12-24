"""Run profile comparisons offline, including editor replacement and cancellation."""
from http.server import ThreadingHTTPServer
import os
from pathlib import Path
from runpy import run_path
from threading import Thread
from playwright.sync_api import sync_playwright, expect

matrix = run_path(str(Path(__file__).with_name('rc91-matrix-browser.py')))
Assets, replace_draft = matrix['Assets'], matrix['replace_draft']


def exercise(browser, origin, width):
    page = browser.new_page(viewport={'width': width, 'height': 850}, service_workers='block')
    errors = []
    page.on('pageerror', lambda e: errors.append(str(e)))
    page.on('request', lambda r: errors.append('non-local request') if
            not r.url.startswith(origin) or r.method != 'GET' else None)
    page.goto(origin)
    at = page.locator
    if not at('#verifyDialog').is_visible():
        at('#openVerify').click()
    at('#vFormat').select_option('merge')
    at('#vStackBuilder > summary').click()
    for key in ['Asm', 'Apm', 'Afm', 'Dns', 'Net']:
        at('#vStack'+key).check()
    at('#vStackBuilder').get_by_text('Preview service configuration', exact=True).click()
    compare = at('#vStackCompareProfiles')
    context = at('#vStackContext')
    preview = at('#vStackPreview')
    run = at('#vStackGenerate')
    editor = at('#vMerge')
    config = at('[data-v=vConfig]')
    compare.check()
    expect(at('#vStackMissing')).to_be_disabled()
    expect(at('#vStackTransport')).to_be_disabled()
    expect(at('#vStackPrefix')).to_have_value('ctx91')
    expect(context).to_have_value('forward')
    forward = preview.text_content()
    assert 'ctx91_access' in forward and 'cookie' in forward
    expected = page.evaluate("""async () => {
        const {default: data}=await import('./rc91-extended-data.mjs');
        return Object.hasOwn(data.receipts,'contexts');
    }""")
    for i, variant in enumerate(['tcp-clientside', 'tcp-serverside', 'http-clientside',
                                 'http-serverside', 'web-no-http']):
        context.select_option(variant)
        original = preview.text_content()
        assert original != forward
        if variant == 'web-no-http':
            assert 'cookie' not in original and '/Common/http ' not in original
        assert at('#vStackBuilder').evaluate('el=>el.scrollWidth<=el.clientWidth+1')
        if i:
            replace_draft(page, run, True)
        else:
            run.click()
        expect(at('#vReview')).to_be_visible()
        expect(editor).to_have_value(original)
        expect(at('#vSend')).to_be_disabled()
        if expected:
            expect(at('#vItems')).to_contain_text('Rejected by MCPD')
            expect(at('#vSaveUndo')).to_be_disabled()
            results = at('#vItems')
            results.get_by_text('Compare a lab alternative', exact=True).click()
            results.get_by_role('button', name='Check alternative offline').click()
            expect(results).to_contain_text('The original proposal is unchanged.')
            expect(editor).to_have_value(original)
            expect(at('#vSend')).to_be_disabled()
        config.click()
        at('#vStackFix').click()
        expect(at('#vItems')).to_be_empty()
        expect(editor).to_have_value(original)
        repaired = preview.text_content()
        if variant == 'web-no-http':
            assert 'cookie' not in repaired and repaired.replace(' /Common/http { }', '') == original
        else:
            assert repaired == forward
        replace_draft(page, run, False)
        expect(editor).to_have_value(original)
        replace_draft(page, run, True)
        expect(at('#vReview')).to_be_visible()
        expect(editor).to_have_value(repaired)
        expect(at('#vSend')).to_be_disabled()
        if expected:
            expect(at('#vItems')).to_contain_text('Accepted by the lab VE')
            expect(at('#vItems')).not_to_contain_text('Rejected by MCPD')
        config.click()
    compare.uncheck()
    expect(at('#vStackPrefix')).to_have_value('st91')
    at('#vStackPrefix').fill('custom')
    compare.check()
    expect(at('#vStackPrefix')).to_have_value('custom')
    context.select_option('forward')
    replace_draft(page, run, True)
    expect(at('#vReview')).to_be_visible()
    expect(at('#vItems')).not_to_contain_text('Accepted by the lab VE')
    expect(at('#vItems')).not_to_contain_text('Rejected by MCPD')
    assert not errors, errors
    page.close()
    print(width, 'profile comparison and repair passed, paired lookup', expected, flush=True)


if __name__ == '__main__':
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as pw:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            browser = pw.chromium.launch(executable_path=os.environ['BROWSER'])
            for width in (375, 1280):
                exercise(browser, f'http://127.0.0.1:{server.server_port}/', width)
            browser.close()
        finally:
            server.shutdown()
