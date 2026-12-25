"""Dual service blocks survive the complete synthetic access and WAF rehearsal."""
import os
import re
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
    profile = 'asm,ltm' if width == 320 else 'apm,ltm'
    at('#vLabBaseline > summary').click()
    at('#vLabProfile').select_option(profile)
    at('#vUseLab').click()
    proposals, synthetic = page.evaluate("""async () => {
        const {snatExamples}=await import('./rc91-snat-examples.mjs');
        const {persistenceExamples}=await import('./rc91-persistence-examples.mjs');
        const {modeledBaseline}=await import('./merge-generator.mjs');
        const pool=snatExamples(),cookie=persistenceExamples();
        return [[[pool[98].text,'SNAT'],[pool[99].text,'SNAT_MODE_REVIEW'],
                 [pool[102].text,'SNAT_DUPLICATE_REVIEW'],[pool[105].text,'SNAT_FAMILY'],
                 [cookie[102].text,'PERSIST_DEFAULT'],[cookie[105].text,'PERSIST_DUPLICATE_COOKIE']],
                modeledBaseline('apm,asm,ltm')];
    }""")
    panel = at('#vSyntheticInventory')
    button = page.get_by_role('button', name='Rehearse rollback offline', exact=True)

    def unchanged(text):
        expect(at('#vMerge')).to_have_value(text)
        expect(at('#vLabProfile')).to_have_value(profile)
        expect(at('#vState')).to_have_text('Change blocked')
        expect(at('#vBack')).to_have_text('Blocked')
        expect(at('#vRisk')).to_have_text('BLOCK')
        expect(at('#vScript')).to_be_empty()
        for control in ('#vSaveUndo', '#vDownloadConf', '#vSend'):
            expect(at(control)).to_be_disabled()

    for text, code in proposals:
        at('#vMerge').fill(text)
        expect(panel).to_have_count(0)
        at('#vRun').click()
        expect(at('#vItems')).to_contain_text('Rollback still required')
        unchanged(text)
        button.click()
        expect(panel).to_be_visible(timeout=30000)
        expect(button).to_be_disabled()
        expect(panel.locator('summary')).to_have_text('Synthetic inventory · Deployment blocked')
        panel.locator('summary').click()
        expect(panel.locator('strong')).to_have_text('APM + ASM + LTM')
        reasons = panel.locator('p')
        expect(reasons.nth(0)).to_contain_text('ACCESS_PROFILE_REVIEW · ')
        expect(reasons.nth(0)).to_contain_text('no configured decision path')
        expect(reasons.nth(0)).to_contain_text('WAF')
        expect(reasons.nth(1)).to_contain_text(code+' · ')
        detail = 'cookie|persist' if code.startswith('PERSIST') else 'IPv6|translat|pool'
        expect(reasons.nth(1)).to_contain_text(re.compile(detail, re.I))
        expect(panel).to_contain_text('Both lab VEs accepted this declaration during validation with their original profiles.')
        expect(panel).to_contain_text('Compare the setting')
        expect(panel).to_contain_text('The example keeps the service names and endpoints.')
        expect(panel).to_contain_text('The model still blocks it because the access policy is empty.')
        expect(panel).to_contain_text('targeted the wrong object')
        expect(panel).to_contain_text(f'blocked all {len(text.splitlines())} attempts with a missing step')
        expect(panel).to_contain_text('no live rollback was performed')
        assert panel.locator('pre').text_content() == synthetic
        expect(panel.locator('button, a, code, textarea')).to_have_count(0)
        expect(panel).not_to_contain_text('delete ')
        expect(at('#vItems')).not_to_contain_text('Example inverse only')
        assert panel.evaluate('el=>el.scrollWidth<=el.clientWidth+1')
        unchanged(text)
        at('[data-v=vConfig]').click()

    edited = proposals[0][0]+' '
    at('#vMerge').fill(edited)
    expect(panel).to_have_count(0)
    at('#vRun').click()
    expect(at('#vItems')).to_contain_text('Appliance outcome unknown')
    expect(button).to_have_count(0)
    expect(panel).to_have_count(0)
    unchanged(edited)
    assert not errors, errors
    page.close()
    print(width, profile, 'all six dual service holds and stale edit passed', flush=True)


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
