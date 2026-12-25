"""ASM availability remains unverified after a modeled inverse on APM + LTM."""
import json
import os
from http.server import ThreadingHTTPServer
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

TEST = Path(__file__).resolve().parent
Assets = run_path(str(TEST / 'rc88-generator-browser.py'))['Assets']


def exercise(browser, origin, width):
    origin = origin.rstrip('/')
    page = browser.new_page(viewport={'width': width, 'height': 880}, service_workers='block')
    page.set_default_timeout(12000)
    errors = []
    page.on('pageerror', lambda error: errors.append(str(error)))
    page.on('download', lambda _: errors.append('Unexpected download'))

    def local_only(route):
        if route.request.method == 'GET' and route.request.url.startswith(origin+'/'):
            return route.continue_()
        errors.append('Unexpected network request')
        route.abort()

    page.route('**/*', local_only)
    page.goto(origin+'/')
    at = page.locator
    if not at('#verifyDialog').is_visible():
        at('#openVerify').click()
    at('#vFormat').select_option('merge')
    page.on('dialog', lambda dialog: dialog.accept())
    record = json.loads((TEST / 'rc91-ve-shared.json').read_bytes())
    assert record['validationOnly'] and record['unchanged'] and not record['deploymentEnabled']
    assert (record['version'], record['build']) == ('17.5.1.6', '0.0.25')
    assert record['profiles'] == ['asm,ltm', 'apm,ltm']
    assert [dict(r['namespaces'])['asm-policy'] for r in record['reports']] == ['OK', 'UNEXPECTED']
    proposal, empty, missing, review = page.evaluate("""async()=>{
        const {buildPair}=await import('./rc91-pair-builder.mjs');
        const pair=(second,variant='pairs')=>buildPair({first:'asm',second,variant}).proposal;
        return [pair('sys'),pair('ltm'),pair('ltm','controls'),pair('apm')];
    }""")
    at('#vLabBaseline > summary').click()
    editor, items = at('#vMerge'), at('#vItems')
    guidance = items.get_by_text('Check ASM provisioning', exact=True)
    probe = 'A separate TMSH list check for ASM policies'
    config = at('[data-v=vConfig]')

    def baseline(profile):
        at('#vLabProfile').select_option(profile)
        at('#vUseLab').click()

    def verify(text):
        editor.fill(text)
        expect(guidance).to_have_count(0)
        expect(items).not_to_contain_text(probe)
        at('#vRun').click()
        expect(at('#vReview')).to_be_visible()
        expect(editor).to_have_value(text)
        expect(at('#vSend')).to_be_disabled()

    def provisioning_block(exact):
        expect(at('#vState')).to_have_text('Change blocked')
        expect(at('#vTx')).to_have_text('PASS')
        expect(at('#vBack')).to_have_text('Verified')
        expect(at('#vRisk')).to_have_text('BLOCK')
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vDownloadConf')).to_be_disabled()
        expect(at('#vScript')).to_contain_text('delete asm policy ')
        expect(items).to_contain_text('ASM_PROVISIONING')
        expect(items).not_to_contain_text('Rejected by MCPD')
        expect(guidance).to_have_count(1)
        note = guidance.locator('..')
        expect(note).to_contain_text('test WAF enforcement')
        assert note.evaluate('el=>el.scrollWidth<=el.clientWidth+1')
        if exact:
            expect(items).to_contain_text('Accepted by the lab VE')
            expect(note).to_contain_text(probe)
            expect(note).to_contain_text('TMOS 17.5.1.6 build 0.0.25')
            expect(note).to_contain_text('unexpected argument or token')
        else:
            expect(items).not_to_contain_text(probe)
            expect(items).not_to_contain_text('Accepted by the lab VE')
            expect(items).to_contain_text('Appliance outcome unknown')

    baseline('apm,ltm')
    verify(proposal)
    provisioning_block(True)
    expect(items).not_to_contain_text('NO_BACKEND')
    config.click()
    verify(proposal.replace('rc91_waf', 'customer_waf'))
    provisioning_block(False)
    config.click()
    verify(empty)
    provisioning_block(True)
    expect(items).to_contain_text('NO_BACKEND')
    config.click()

    # A separate comparison must keep both risks visible while leaving
    # the original missing-pool rejection and original proposal intact.
    verify(missing)
    expect(guidance).to_have_count(0)
    expect(items).to_contain_text('Rejected by MCPD')
    heading = items.get_by_text('Compare a lab alternative', exact=True)
    heading.click()
    panel = heading.locator('..')
    assert panel.locator('pre').text_content() == empty
    panel.get_by_role('button', name='Check alternative offline').click()
    result = panel.locator('p').last
    expect(result).to_contain_text('Alternative only · Accepted by the lab VE')
    expect(result).to_contain_text('Deployment remains blocked.')
    expect(result).to_contain_text('no administratively enabled backend')
    expect(result).to_contain_text(probe)
    expect(result).to_contain_text('The original proposal is unchanged.')
    expect(at('#vTx')).to_have_text('FAIL')
    expect(at('#vSaveUndo')).to_be_disabled()
    expect(editor).to_have_value(missing)
    config.click()

    # Incomplete coverage keeps its existing namespace comparison.
    verify(review)
    expect(at('#vTx')).to_have_text('REVIEW')
    expect(at('#vBack')).to_have_text('Blocked')
    expect(items).to_contain_text('Rollback still required')
    expect(items).not_to_contain_text('ASM_PROVISIONING')
    expect(guidance).to_have_count(0)
    expect(items).not_to_contain_text(probe)
    config.click()
    baseline('asm,ltm')
    for text in (empty, proposal):
        verify(text)
        expect(at('#vTx')).to_have_text('PASS')
        expect(at('#vBack')).to_have_text('Verified')
        expect(items).to_contain_text('Accepted by the lab VE')
        expect(guidance).to_have_count(0)
        expect(items).not_to_contain_text(probe)
        expect(items).not_to_contain_text('ASM_PROVISIONING')
        if text == empty:
            expect(items).to_contain_text('NO_BACKEND')
            expect(at('#vRisk')).to_have_text('BLOCK')
        else:
            expect(at('#vRisk')).not_to_have_text('BLOCK')
        config.click()
    assert not errors, errors
    page.close()
    print(width, 'ASM provisioning, separate list evidence, secondary risk and edited draft passed', flush=True)


if __name__ == '__main__':
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as pw:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            browser = pw.chromium.launch(executable_path=os.environ['BROWSER'])
            for width in (320, 1280):
                exercise(browser, f'http://127.0.0.1:{server.server_port}', width)
            browser.close()
        finally:
            server.shutdown()
