"""Recorded TMSH list probes clarify opaque merges without changing their holds."""
import os
from http.server import ThreadingHTTPServer
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

Assets = run_path(str(Path(__file__).with_name('rc88-generator-browser.py')))['Assets']


def exercise(browser, origin, width):
    page = browser.new_page(viewport={'width': width, 'height': 850}, service_workers='block')
    page.set_default_timeout(10000)
    errors = []
    page.on('pageerror', lambda err: errors.append(str(err)))
    page.on('dialog', lambda dialog: dialog.accept())
    page.goto(origin)
    at = page.locator
    if not at('#verifyDialog').is_visible():
        at('#openVerify').click()
    at('#vFormat').select_option('merge')
    at('#vPairBuilder > summary').click()
    panel = at('#vNamespaceComparison')

    def generate(profile, first, second):
        at('#vPairProfile').select_option(profile)
        at('#vPairFirst').select_option(first)
        at('#vPairSecond').select_option(second)
        at('#vPairGenerate').click()
        expect(at('#vReview')).to_be_visible()
        expect(at('#vState')).to_have_text('Change blocked')
        expect(at('#vSendBox')).to_be_hidden()

    def check(profile, first, second, opaque):
        generate(profile, first, second)
        expect(at('#vItems')).to_contain_text('Rollback still required')
        expect(at('#vItems')).to_contain_text('with '+profile.upper())
        expect(at('#vState')).to_have_text('Change blocked')
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vSendBox')).to_be_hidden()
        expect(panel.locator('summary')).to_have_text('Compare TMSH visibility on both lab VEs')
        expect(panel).not_to_have_attribute('open', '')
        panel.locator('summary').click()
        expect(panel.locator('strong')).to_have_count(opaque)
        expect(panel).to_contain_text('TMOS 17.5.1.6 build 0.0.25')
        expect(panel).to_contain_text('A successful list can be empty')
        expect(panel).to_contain_text('This change stays blocked')
        assert panel.evaluate('el=>el.scrollWidth<=el.clientWidth+1')
        expect(at('#vState')).to_have_text('Change blocked')

    for modules in ['asm,ltm', 'apm,ltm']:
        check(modules, 'apm', 'pem', 2)
        expect(panel).to_contain_text('apm url-filter /Common/rc91_filter · line 1')
        expect(panel).to_contain_text('ASM + LTM · unexpected argument or token / APM + LTM · list command succeeded')
        expect(panel).to_contain_text('pem policy /Common/rc91_pem · line 2')
        expect(panel).to_contain_text('ASM + LTM · unexpected argument or token / APM + LTM · unexpected argument or token')
        expect(panel).to_contain_text('APM + LTM validated the detached filters')
        at('[data-v="vConfig"]').click()
        at('#vMerge').fill(at('#vMerge').input_value()+' ')
        expect(panel).to_have_count(0)
        at('#vRun').click()
        expect(at('#vReview')).to_be_visible()
        expect(at('#vItems')).to_contain_text('Appliance outcome unknown')
        expect(panel).to_have_count(0)
        expect(at('#vSaveUndo')).to_be_disabled()
        at('[data-v="vConfig"]').click()

    # Verify all eight existing filter pairs and their held ASM peers.
    pairs = [('ltm', 'apm')] + [('apm', m) for m in ('irules', 'tls', 'net', 'sys', 'cm', 'auth', 'url-db')]
    for first, second in pairs:
        generate('apm,ltm', first, second)
        expect(at('#vBack')).to_have_text('Verified')
        expect(at('#vRisk')).to_have_text('BLOCK')
        expect(panel).to_have_count(0)
        at('[data-v="vConfig"]').click()
        generate('asm,ltm', first, second)
        expect(at('#vItems')).to_contain_text('Rollback still required')
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(panel).to_contain_text('APM + LTM validated the detached filters')
        at('[data-v="vConfig"]').click()

    for first, second in [('asm', 'apm'), ('apm', 'dos')]:
        generate('apm,ltm', first, second)
        expect(at('#vItems')).to_contain_text('Rollback still required')
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(panel).to_have_count(1)
        at('[data-v="vConfig"]').click()

    check('apm,ltm', 'dos', 'url-db', 1)
    expect(panel).to_contain_text('security dos profile /Common/rc91_dos')
    expect(panel).to_contain_text('MCPD rejected create with delete (01070295:3)')
    expect(panel).to_contain_text('APM + LTM stopped both at the first command')
    # Only the DoS profile is opaque. Category controls must not spill into this panel.
    expect(panel).not_to_contain_text('sys url-db url-category')
    expect(panel).not_to_contain_text('two example categories')
    expect(panel).to_contain_text('The lab discarded all command trials')
    expect(at('#vSaveUndo')).to_be_disabled()
    assert not errors, errors
    page.close()
    print(width, 'paired namespace comparison, staged controls and edited draft invalidation passed', flush=True)


if __name__ == '__main__':
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as pw:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            browser = pw.chromium.launch(executable_path=os.environ['BROWSER'])
            for width in (320, 1280):
                exercise(browser, f'http://127.0.0.1:{server.server_port}/', width)
            browser.close()
        finally:
            server.shutdown()
