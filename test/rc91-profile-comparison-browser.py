"""Rehearsals show separate profile evidence without replacing the selected inventory."""
from http.server import ThreadingHTTPServer
import os
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

Assets = run_path(str(Path(__file__).with_name('rc88-generator-browser.py')))['Assets']


def exercise(browser, origin, width):
    page = browser.new_page(viewport={'width': width, 'height': 880}, service_workers='block')
    page.set_default_timeout(10000)
    errors = []
    page.on('pageerror', lambda e: errors.append(str(e)))
    page.goto(origin + '/')
    at = page.locator
    if not at('#verifyDialog').is_visible():
        at('#openVerify').click()
    at('#vFormat').select_option('merge')
    at('#vPairBuilder > summary').click()
    selected = 'asm,ltm' if width == 320 else 'apm,ltm'
    peer = 'APM + LTM' if width == 320 else 'ASM + LTM'
    at('#vPairProfile').select_option(selected)
    at('#vPairGenerate').click()
    expect(at('#vReview')).to_be_visible()
    rows = page.evaluate("""async width => {
        const {guardExamples}=await import('./rc91-guard-examples.mjs');
        const {accessfixExamples}=await import('./rc91-accessfix-examples.mjs');
        const {httpchainsExamples}=await import('./rc91-httpchains-examples.mjs');
        return width===320?[accessfixExamples()[5].text,accessfixExamples()[13].text]:
            [guardExamples()[1].text,httpchainsExamples()[0].text];
    }""", width)
    for change in rows:
        at('[data-v=vConfig]').click()
        at('#vMerge').fill(change)
        expect(at('#vProfileComparison')).to_have_count(0)
        at('#vRun').click()
        expect(at('#vReview')).to_be_visible()
        expect(at('#vTx')).to_have_text('REVIEW')
        page.get_by_role('button', name='Rehearse rollback offline', exact=True).click()
        panel = at('#vProfileComparison')
        expect(panel).to_be_visible()
        panel.locator('summary').click()
        expect(panel).to_contain_text(peer)
        expect(panel).to_contain_text('The complete inverse restored the model.')
        expect(panel).to_contain_text('No live rollback was performed.')
        if change == rows[0]:
            expect(panel).to_contain_text('Deployment blocked')
        expect(panel.locator('button, a, code, input, pre')).to_have_count(0)
        expect(at('#vTx')).to_have_text('REVIEW')
        expect(at('#vBack')).to_have_text('Blocked')
        expect(at('#vRisk')).to_have_text('BLOCK')
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vSend')).to_be_disabled()
        expect(at('#vPairProfile')).to_have_value(selected)
        expect(at('#vMerge')).to_have_value(change)
        assert panel.evaluate('(p)=>p.scrollWidth<=p.clientWidth+1')
    at('[data-v=vConfig]').click()
    at('#vMerge').fill(rows[-1].replace('/Common/', '/Common/edited_', 1))
    expect(at('#vProfileComparison')).to_have_count(0)
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(at('#vProfileComparison')).to_have_count(0)
    expect(at('#vSend')).to_be_disabled()
    assert not errors, errors
    page.close()
    print(width, 'passed paired profile comparisons and edit isolation', flush=True)


if __name__ == '__main__':
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as p:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            browser = p.chromium.launch(executable_path=os.environ['BROWSER'])
            for size in (320, 1280):
                exercise(browser, f'http://127.0.0.1:{server.server_port}', size)
            browser.close()
        finally:
            server.shutdown()
