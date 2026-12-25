"""A Deny-only access graph and WAF can be rehearsed only in a separate model."""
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
    page.set_default_timeout(10000)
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
    classic, complete, tls, missing, independent, synthetic = page.evaluate("""async () => {
        const {accessExamples}=await import('./rc91-access-examples.mjs');
        const {accessfixExamples}=await import('./rc91-accessfix-examples.mjs');
        const {tlsfixExamples}=await import('./rc91-tlsstack-examples.mjs');
        const {modeledBaseline}=await import('./merge-generator.mjs');
        const classic=accessfixExamples()[21].text;
        const probe=classic.replaceAll(/path91_(?!access|rule)/g,'shop91_')
            .replaceAll('192.0.2.181','192.0.2.193')
            .replaceAll('198.51.100.181:443','203.0.113.206:9443')
            .replaceAll('shop91_node:8443','shop91_node:443');
        return [classic,accessfixExamples()[23].text,tlsfixExamples()[27].text,
                accessExamples()[48].text,probe,modeledBaseline('apm,asm,ltm')];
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

    def verify(text):
        at('#vMerge').fill(text)
        expect(panel).to_have_count(0)
        at('#vRun').click()
        expect(at('#vReview')).to_be_visible()
        unchanged(text)

    for proposal, count in [(classic, 11), (complete, 16), (tls, 17)]:
        verify(proposal)
        expect(at('#vItems')).to_contain_text('Rollback still required')
        expect(at('#vItems')).to_contain_text('with '+profile.upper())
        button.click()
        expect(panel).to_be_visible(timeout=30000)
        expect(button).to_be_disabled()
        expect(panel.locator('summary')).to_have_text('Synthetic inventory · Deployment blocked')
        panel.locator('summary').click()
        expect(panel.locator('strong')).to_have_text('APM + ASM + LTM')
        expect(panel).to_contain_text('APM_PAIR · The only configured access ending is Deny.')
        expect(panel).to_contain_text('WAF enforcement')
        expect(panel).to_contain_text('Both lab VEs accepted this declaration during validation with their original profiles.')
        expect(panel).to_contain_text('targeted the wrong object')
        expect(panel).to_contain_text(f'blocked all {count} attempts with a missing step')
        expect(panel).to_contain_text('no live rollback was performed')
        assert panel.locator('pre').text_content() == synthetic
        expect(panel.locator('button, a, code, textarea')).to_have_count(0)
        expect(panel).not_to_contain_text('delete ')
        expect(at('#vItems')).not_to_contain_text('Example inverse only')
        assert panel.evaluate('el=>el.scrollWidth<=el.clientWidth+1')
        unchanged(proposal)
        at('[data-v=vConfig]').click()

    # The accepted declaration with an unresolved customization group is held.
    verify(missing)
    example = at('#vItems > div').filter(has_text='Logout group comparison')
    expect(example).to_contain_text('The draft points to path91_absent')
    expect(example).to_contain_text('The only configured ending is still Deny')
    example.locator('summary').click()
    assert example.locator('pre').text_content() == classic
    example.get_by_role('button', name='Check alternative offline').click()
    expect(example).to_contain_text('Rollback still needs verification')
    expect(example).to_contain_text('The original proposal is unchanged')
    unchanged(missing)
    button.click()
    expect(at('#vItems')).to_contain_text('Test allowed and denied sessions')
    expect(panel).to_have_count(0)
    unchanged(missing)
    at('[data-v=vConfig]').click()
    # Accessprobe #40 and a one-byte edit must not inherit archived eligibility.
    for text in (independent, classic+' '):
        verify(text)
        expect(at('#vItems')).to_contain_text('Appliance outcome unknown')
        expect(button).to_have_count(0)
        expect(panel).to_have_count(0)
        at('[data-v=vConfig]').click()
    assert not errors, errors
    page.close()
    print(width, profile, 'Deny and WAF synthetic-only rehearsal, incomplete binding and stale input checks passed', flush=True)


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
