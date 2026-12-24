"""Exercise the Studio monitor guard and fixed recovery alternatives in Chrome."""
from http.server import ThreadingHTTPServer
from pathlib import Path
from runpy import run_path
from threading import Thread
import os
from playwright.sync_api import expect, sync_playwright

Assets = run_path(str(Path(__file__).with_name('rc88-generator-browser.py')))['Assets']


def exercise(browser, origin, width):
    page = browser.new_page(viewport={'width': width, 'height': 850})
    page.set_default_timeout(6000)
    errors = []
    page.on('pageerror', lambda error: errors.append(str(error)))
    page.goto(origin)
    if not page.locator('#verifyDialog').is_visible():
        page.locator('#openVerify').click()
    at = page.locator
    batch = ('create ltm monitor https /Common/qa_health defaults-from /Common/https interval 5 timeout 16\n'
             'delete ltm monitor https /Common/qa_health')
    at('#vBatch').fill(batch)
    at('#vRun').click()
    expect(at('#vInputError')).to_contain_text('01020036')
    expect(at('#vState')).to_have_text('Separate rollback required')
    expect(at('#vSend')).to_be_disabled()
    expect(at('#vBatch')).to_have_value(batch)
    expect(at('#vTx')).to_have_text('Rejected by MCPD')
    expect(at('#vInputError')).to_contain_text('Both lab VEs rejected')
    at('#vBatch').fill(batch.replace('qa_health', 'mine'))
    at('#vRun').click()
    expect(at('#vInputError')).to_contain_text('01020036')
    expect(at('#vInputError')).not_to_contain_text('Both lab VEs rejected')
    at('#vBatch').fill('')
    at('#vLtmTrial').click()
    expect(at('#vItems')).to_contain_text('Both lab VEs accepted')
    expect(at('#vItems')).to_contain_text('POOL_PRIORITY_CAPACITY')
    expect(at('#vTx')).to_have_text('Lab accepted')
    expect(at('#vBack')).to_have_text('Device unknown')
    expect(at('#vSend')).to_be_disabled()
    expect(at('#vSaveUndo')).to_be_disabled()
    original = at('#vBatch').input_value()
    page.once('dialog', lambda d: d.accept())
    page.get_by_role('button', name='Review tested alternative').click()
    expect(at('#vItems')).not_to_contain_text('POOL_PRIORITY_CAPACITY')
    expect(at('#vItems')).to_contain_text('Both lab VEs accepted')
    expect(at('#vItems')).to_contain_text('predicts possible acceptance')
    expect(at('#vTx')).to_have_text('Lab accepted')
    expect(at('#vSend')).to_be_disabled()
    assert original != at('#vBatch').input_value()
    at('[data-v=vConfig]').click()
    at('#vBatch').fill(original.replace('qa_', 'edited_'))
    expect(at('#vItems')).to_be_empty()
    at('#vRun').click()
    expect(at('#vItems')).to_contain_text('MCPD result unknown')
    expect(at('#vItems')).to_contain_text('POOL_PRIORITY_CAPACITY')
    expect(at('#vItems')).not_to_contain_text('Both lab VEs accepted')
    expect(at('#vSend')).to_be_disabled()
    at('[data-v=vConfig]').click()
    at('#vBatch').fill('')
    at('[data-v=vQualification]').click()
    page.get_by_role('button', name='Show VE reviews').click()
    link = at('#vQualification [data-review-source]').first
    link.wait_for(state='attached')
    link.locator('xpath=ancestor::details[1]/summary').first.click()
    link.click()
    at('#vReviewChoice').wait_for(state='attached')
    sources = page.evaluate("""async()=>{
        const {reviewOptions}=await import('/rc88-review-editor.mjs');
        const entries=await reviewOptions();
        return [1,2,4,6,15,25,35].map(index=>entries.find(e=>e.service?.index===index).source);
    }""")
    root = at('#vReviewDrafts')
    detail = root.locator('.ltmRecoveryExample')
    for i, source in enumerate(sources):
        at('#vReviewChoice').select_option(source)
        if i == 6:
            expect(detail).to_have_count(0)
            continue
        expect(detail).to_be_visible()
        detail.locator('summary').click()
        if i < 2:
            expect(detail).to_contain_text('01020036')
            expect(detail.locator('pre').first).to_contain_text('monitor /Common/https')
        previous = at('#vMerge').input_value()
        detail.get_by_role('button', name='Test TMSH alternative').click()
        expect(detail).to_contain_text('Offline rollback restored the sample configuration')
        expect(detail.locator('pre').last).to_contain_text('delete ltm virtual /Common/qa_service')
        expect(detail.locator('pre').last).not_to_contain_text('delete ltm monitor')
        expect(at('#vMerge')).to_have_value(previous)
        expect(at('#vSend')).to_be_disabled()
        assert detail.evaluate('el=>el.scrollWidth<=el.clientWidth+1')
        if i == 0:
            root.get_by_text('Customize the example', exact=True).click()
            root.get_by_label('Name prefix').fill('example')
            expect(detail).to_be_hidden()
            root.get_by_label('Name prefix').fill('qa')
            expect(detail).to_be_visible()
    assert not errors, errors
    page.close()
    print('Monitor rejection, LTM alternatives and edited draft isolation passed at', width, flush=True)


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
