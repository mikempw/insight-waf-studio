"""Existing lab alternatives and routing holds remain separate from rollback results."""
import json
import os
from http.server import ThreadingHTTPServer
from pathlib import Path
from runpy import run_path
import subprocess
from threading import Thread

from playwright.sync_api import expect, sync_playwright

TEST = Path(__file__).resolve().parent
Assets = run_path(str(TEST / 'rc88-generator-browser.py'))['Assets']


def samples():
    return json.loads(subprocess.check_output(['node', '--input-type=module', '-e', """
        import {prepareFull,selectCases} from './ve-corpus.mjs';
        await prepareFull();
        const proposal=(p,i)=>selectCases('rc88-full-asm-'+p)[i].text;
        const rows=[[6,1],[3,138],['gateways',3],['vsix',17],['contexts',19]];
        process.stdout.write(JSON.stringify(rows.map(([p,i])=>[p,proposal(p,i)])));
    """], cwd=TEST))


def exercise(browser, origin, width, profile, rows):
    page = browser.new_page(viewport={'width': width, 'height': 880}, service_workers='block')
    page.set_default_timeout(10000)
    errors = []
    page.on('pageerror', lambda error: errors.append(str(error)))

    def local_only(route):
        if route.request.method == 'GET' and route.request.url.startswith(origin + '/'):
            return route.continue_()
        errors.append('Unexpected network request')
        route.abort()

    page.route('**/*', local_only)
    page.goto(origin + '/')
    at = page.locator
    if not at('#verifyDialog').is_visible():
        at('#openVerify').click()
    at('#vFormat').select_option('merge')
    at('#vLabBaseline > summary').click()
    at('#vLabProfile').select_option(profile)
    # Simulate a paste before a deferred module import could complete.
    page.evaluate('''text => {
        document.querySelector('#vUseLab').click();
        const editor = document.querySelector('#vMerge');
        editor.value = text;
        editor.dispatchEvent(new Event('input', {bubbles: true}));
    }''', rows[0][1])
    expect(at('#vMerge')).to_have_value(rows[0][1])
    expect(at('#vBaseline')).to_contain_text(profile.upper().replace(',', ' + '))
    items = at('#vItems')
    compare = items.get_by_text('Compare a lab alternative', exact=True)
    for index, (part, change) in enumerate(rows):
        if part == 'contexts' and profile != 'apm,ltm':
            continue
        if index:
            at('#vMerge').fill(change)
        expect(items).to_be_empty()
        at('#vRun').click()
        expect(at('#vReview')).to_be_visible()
        expect(at('#vState')).to_have_text('Change blocked')
        expect(at('#vTx')).to_have_text('PASS')
        expect(at('#vBack')).to_have_text('Verified')
        expect(at('#vRisk')).to_have_text('BLOCK')
        expect(at('#vSend')).to_be_disabled()
        if isinstance(part, int):
            expect(items).to_contain_text('Port translation is disabled')
            corrected = change.replace('translate-port disabled', 'translate-port enabled')
            corrected = corrected.replace('translate-address disabled', 'translate-address enabled')
            compare.click()
            panel = items.locator('details').filter(has=page.get_by_text('Compare a lab alternative', exact=True))
            assert panel.locator('pre').text_content() == corrected
            if part == 3:
                expect(items).to_contain_text('both address and port translation')
            panel.get_by_role('button', name='Check alternative offline', exact=True).click()
            expect(panel).to_contain_text('The original proposal is unchanged.')
            expect(panel).to_contain_text('The inverse restored the modeled baseline.')
            assert panel.evaluate('(el)=>el.scrollWidth<=el.clientWidth+1')
        elif part != 'contexts':
            expect(items).to_contain_text('No exported route')
            expect(compare).to_have_count(0)
        expect(at('#vMerge')).to_have_value(change)
        expect(at('#vState')).to_have_text('Change blocked')
        at('[data-v=vConfig]').click()
        at('#vMerge').fill(change + ' ')
        expect(compare).to_have_count(0)
    assert not errors, errors
    page.close()
    print(width, profile, 'traffic blocks and comparison edits passed', flush=True)


if __name__ == '__main__':
    rows = samples()
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as p:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            browser = p.chromium.launch(executable_path=os.environ['BROWSER'])
            for width, profile in [(320, 'apm,ltm'), (1280, 'asm,ltm')]:
                exercise(browser, f'http://127.0.0.1:{server.server_port}', width, profile, rows)
            browser.close()
        finally:
            server.shutdown()
