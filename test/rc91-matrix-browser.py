"""Exercise the packaged multi-module merge and TMSH forecast paths."""
import os
from http.server import ThreadingHTTPServer
from pathlib import Path
from runpy import run_path
from threading import Thread
from playwright.sync_api import expect, sync_playwright

Assets = run_path(str(Path(__file__).with_name('rc88-generator-browser.py')))['Assets']


def exercise(browser, origin, width, recorded=True):
    page = browser.new_page(viewport={'width': width, 'height': 850})
    errors = []
    page.on('pageerror', lambda err: errors.append(str(err)))
    page.set_default_timeout(8000)
    page.goto(origin)
    at = page.locator
    if not at('#verifyDialog').is_visible():
        at('#openVerify').click()
    at('#vFormat').select_option('merge')
    at('#vPairBuilder > summary').click()
    at('#vPairFirst').select_option('apm')
    at('#vPairSecond').select_option('afm')
    at('#vPairProfile').select_option('apm,ltm')
    assert at('#vPairBuilder').evaluate('el=>el.scrollWidth<=el.clientWidth+1')
    at('#vPairGenerate').click()
    expect(at('#vReview')).to_be_visible()
    expect(at('#vItems')).to_contain_text('Offline merge')
    expect(at('#vItems')).to_contain_text('does not list AFM')
    expect(at('#vItems')).to_contain_text('Forward check only')
    expect(at('#vSaveUndo')).to_be_disabled()
    expect(at('#vSend')).to_be_disabled()
    if recorded:
        expect(at('#vItems')).to_contain_text('Accepted by the lab VE')
    at('[data-v=vConfig]').click()
    original = at('#vMerge').input_value()
    at('#vPairVariant').select_option('controls')
    expect(at('#vItems')).to_be_empty()
    at('#vRun').click()
    expect(at('#vState')).to_have_text('Input needed')
    page.once('dialog', lambda d: d.dismiss())
    at('#vPairGenerate').click()
    expect(at('#vMerge')).to_have_value(original)
    page.once('dialog', lambda d: d.accept())
    at('#vPairGenerate').click()
    expect(at('#vReview')).to_be_visible()
    expect(at('#vItems')).not_to_contain_text('Accepted by the lab VE')
    expect(at('#vState')).to_have_text('Change blocked')
    expect(at('#vSend')).to_be_disabled()
    at('[data-v=vConfig]').click()
    if recorded:
        expect(at('#vItems')).to_contain_text('Rejected by MCPD')
        for vlan in ['vlan', 'edge91_vlan']:
            draft = 'asm policy /Common/edge91_waf { }\nnet vlan /Common/'+vlan+' { tag 301 }\n'
            at('#vMerge').fill(draft)
            at('#vRun').click()
            expect(at('#vReview')).to_be_visible()
            if vlan == 'vlan':
                expect(at('#vState')).to_have_text('Change blocked')
                expect(at('#vTx')).to_have_text('Rejection risk')
                expect(at('#vItems')).to_contain_text('01070088')
                expect(at('#vSaveUndo')).to_be_disabled()
            else:
                expect(at('#vItems')).to_contain_text('Accepted by the lab VE')
            at('[data-v=vConfig]').click()
    at('#vStackBuilder > summary').click()
    for field in ['Asm','Apm','Afm','Dns','Net','Missing']:
        at('#vStack'+field).check()
    assert at('#vStackBuilder').evaluate('el=>el.scrollWidth<=el.clientWidth+1')
    expect(at('#vStackRemedy')).to_contain_text('st91_edge')
    page.once('dialog', lambda d: d.accept())
    at('#vStackGenerate').click()
    expect(at('#vReview')).to_be_visible()
    expect(at('#vState')).to_have_text('Change blocked')
    expect(at('#vItems')).not_to_contain_text('Accepted by the lab VE')
    expect(at('#vSaveUndo')).to_be_disabled()
    broken = at('#vMerge').input_value()
    assert 'st91_missing' in broken
    at('[data-v=vConfig]').click()
    at('#vStackFix').click()
    expect(at('#vStackMissing')).not_to_be_checked()
    expect(at('#vStackGenerate')).to_be_focused()
    page.once('dialog', lambda d: d.accept())
    at('#vStackGenerate').click()
    expect(at('#vReview')).to_be_visible()
    expect(at('#vMerge')).to_have_value(broken.replace('st91_missing','st91_edge'))
    expect(at('#vItems')).to_contain_text('Offline merge')
    expect(at('#vItems')).to_contain_text('does not list')
    expect(at('#vSend')).to_be_disabled()
    expect(at('#vSaveUndo')).to_be_disabled()
    at('[data-v=vConfig]').click()
    at('#vStackPrefix').fill('illegal/')
    expect(at('#vStackGenerate')).to_be_disabled()
    at('#vStackPrefix').fill('sampleSite')
    page.once('dialog', lambda d: d.accept())
    at('#vStackGenerate').click()
    expect(at('#vReview')).to_be_visible()
    expect(at('#vItems')).not_to_contain_text('Accepted by the lab VE')
    assert 'sampleSite_service' in at('#vMerge').input_value()
    at('[data-v=vConfig]').click()
    at('#vClear').click()
    draft = 'create net vlan /Common/site tag 304\ncreate net self /Common/site_self address 192.0.2.2/24 vlan /Common/unavailable allow-service none'
    at('#vBatch').fill(draft)
    at('#vRun').click()
    expect(at('#vItems')).to_contain_text('MCPD result unknown')
    expect(at('#vState')).not_to_have_text('Offline checks passed')
    expect(at('#vSend')).to_be_disabled()
    if recorded:
        # Compare a missing key with and without the cleanup command.
        change = 'create ltm profile client-ssl /Common/qa_ssl_file defaults-from /Common/clientssl cert /Common/default.crt key /Common/missing.key'
        for cleanup in [True, False]:
            at('[data-v=vConfig]').click()
            at('#vBatch').fill(change + ('\ndelete ltm profile client-ssl /Common/qa_ssl_file' if cleanup else ''))
            at('#vRun').click()
            expect(at('#vReview')).to_be_visible()
            expect(at('#vSend')).to_be_disabled()
            if cleanup:
                expect(at('#vItems')).to_contain_text('Cleanup hides a missing dependency')
                expect(at('#vTx')).to_have_text('Cleanup only')
            else:
                expect(at('#vState')).to_have_text('Change blocked')
                expect(at('#vItems')).to_contain_text('rejected these commands')
        page.once('dialog', lambda d: d.accept())
        page.get_by_role('button',name='Review tested alternative').click()
        expect(at('#vBatch')).to_have_value(change.replace('missing.key','default.key'))
        expect(at('#vItems')).to_contain_text('accepted the batch for validation only')
        expect(at('#vSend')).to_be_disabled()
    assert not errors, errors
    page.close()
    print(width, 'passed paired drafts, service links, missing references and edit isolation', flush=True)


if __name__ == '__main__':
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as p:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            browser = p.chromium.launch(executable_path=os.environ['BROWSER'])
            for width in (320, 375, 1280):
                exercise(browser, f'http://127.0.0.1:{server.server_port}/', width)
            browser.close()
        finally:
            server.shutdown()
