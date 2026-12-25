"""A separate DNS and WAF inventory must never replace or clear the selected profile."""
from http.server import ThreadingHTTPServer
import os
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

Assets = run_path(str(Path(__file__).with_name('rc88-generator-browser.py')))['Assets']


def exercise(browser, origin, width, profile):
    page = browser.new_page(viewport={'width': width, 'height': 880}, service_workers='block')
    page.set_default_timeout(10000)
    errors = []
    page.on('pageerror', lambda error: errors.append(str(error)))
    page.on('download', lambda _: errors.append('Unexpected file download'))

    def local_only(route):
        if route.request.method == 'GET' and route.request.url.startswith(origin + '/') and '?' not in route.request.url:
            return route.continue_()
        errors.append('Unexpected network request')
        route.abort()

    page.route('**/*', local_only)
    page.goto(origin + '/')
    at = page.locator
    at('#vFormat').select_option('merge')
    at('#vDnswafBuilder > summary').click()
    at('#vDnswafProfile').select_option(profile)
    expect(at('#vDnswafCase')).to_have_value('combined-standard')
    modules = ','.join(sorted({'gtm', 'asm', *profile.split(',')}))
    original, synthetic, standard, custom = page.evaluate("""async ([profile, modules]) => {
        const {modeledBaseline}=await import('./merge-generator.mjs');
        const {dnswafExamples}=await import('./rc91-dnswaf-examples.mjs');
        const {dnswafcustomExamples}=await import('./rc91-dnswafcustom-examples.mjs');
        return [modeledBaseline(profile),modeledBaseline(modules),
                dnswafExamples()[0].text,dnswafcustomExamples()[0].text];
    }""", [profile, modules])
    assert original != synthetic and 'sys provision gtm ' not in original
    assert 'sys provision gtm ' in synthetic and 'sys provision asm ' in synthetic
    items, panel = at('#vItems'), at('#vSyntheticInventory')
    button = page.get_by_role('button', name='Rehearse rollback offline', exact=True)
    editor, config = at('#vMerge'), at('[data-v=vConfig]')

    def held(proposal):
        expect(at('#vTx')).to_have_text('REVIEW')
        expect(at('#vBack')).to_have_text('Blocked')
        expect(at('#vRisk')).to_have_text('BLOCK')
        expect(at('#vState')).to_have_text('Change blocked')
        expect(at('#vBaseline')).to_have_text('Modeled lab baseline · ' + profile.upper().replace(',', ' + ')
                                             + ' · TMOS 17.5.1.6 build 0.0.25')
        expect(at('#vDnswafProfile')).to_have_value(profile)
        expect(at('#vScript')).to_be_empty()
        expect(at('#vNative')).to_have_text('Not run')
        for control in ('#vSaveUndo', '#vDownloadConf', '#vSend'):
            expect(at(control)).to_be_disabled()
        assert editor.input_value() == proposal
        assert page.evaluate('window.downloads.length') == 0

    at('#vDnswafGenerate').click()
    for proposal in (standard, custom):
        if proposal == custom:
            config.click()
            editor.fill(custom)
            expect(panel).to_have_count(0)
            at('#vRun').click()
        expect(at('#vReview')).to_be_visible()
        held(proposal)
        expect(items).to_contain_text('Recorded appliance result')
        expect(items).to_contain_text('Rollback still required')
        expect(items).to_contain_text('DNS_SCOPE')
        if proposal == standard:
            diagram = at('#vDnswafReview')
            expect(diagram).to_contain_text('GTM is absent from this modeled profile')
            assert ('ASM is also absent' in diagram.inner_text()) == (profile == 'apm,ltm')
            expect(diagram).to_contain_text('No DNS response, site health, TLS handshake, WAF enforcement or traffic delivery was verified')
        expect(panel).to_have_count(0)
        button.click()
        expect(panel, f'{width}px {profile} inventory').to_be_visible(timeout=25000)
        expect(button).to_be_disabled()
        expect(items).to_contain_text('Only the synthetic inventory restored the model under strict verification')
        expect(items).to_contain_text('Deployment remains blocked')
        expect(items).not_to_contain_text('Example inverse only')
        summary = panel.locator('summary')
        expect(summary).to_have_text('Synthetic inventory · Deployment blocked')
        assert not panel.evaluate('el => el.open')
        summary.click()
        expect(panel.locator('strong')).to_have_text(modules.upper().replace(',', ' + '))
        expect(panel).to_contain_text('DNS_WAF_SITE · ')
        expect(panel).to_contain_text('Only one site has a local web listener')
        expect(panel).to_contain_text('DNS failover')
        expect(panel).to_contain_text('WAF enforcement on both sites')
        expect(panel).to_contain_text('targeted the wrong object')
        expect(panel).to_contain_text('blocked all 17 attempts with a missing step')
        expect(panel).to_contain_text('No device was provisioned, no traffic was tested and no live rollback was performed')
        assert panel.locator('pre').text_content() == synthetic
        expect(panel.locator('button, a, code, input, textarea, script')).to_have_count(0)
        expect(panel).not_to_contain_text('delete ')
        assert panel.evaluate('el => el.scrollWidth <= el.clientWidth + 1')
        held(proposal)

    # Neither a renamed proposal nor an imported, byte-identical baseline
    # may inherit a proof recorded for the modeled example.
    config.click()
    edited = custom.replace('orders.example.invalid', 'other-shop.example.invalid')
    assert edited != custom
    editor.fill(edited)
    expect(panel).to_have_count(0)
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(items).not_to_contain_text('Recorded appliance result')
    expect(button).to_have_count(0)
    held(edited)
    config.click()
    editor.fill(standard)
    at('#vFile').set_input_files({'name': 'local.conf', 'mimeType': 'text/plain', 'buffer': original.encode()})
    expect(at('#vBaseline')).to_contain_text('local.conf')
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(items).not_to_contain_text('Recorded appliance result')
    expect(button).to_have_count(0)
    expect(panel).to_have_count(0)
    expect(at('#vSaveUndo')).to_be_disabled()
    expect(at('#vSend')).to_be_disabled()
    assert not errors, errors
    page.close()
    print(width, profile, 'passed DNS and WAF inventory rehearsal and isolation', flush=True)


if __name__ == '__main__':
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as p:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            browser = p.chromium.launch(executable_path=os.environ['BROWSER'])
            for size in (320, 1280):
                for selected in ('asm,ltm', 'apm,ltm'):
                    exercise(browser, f'http://127.0.0.1:{server.server_port}', size, selected)
            browser.close()
        finally:
            server.shutdown()
