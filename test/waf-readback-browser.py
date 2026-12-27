"""Exercise the recorded ASM readback hold with Chrome and the bundled worker."""
import json
import os
from http.server import ThreadingHTTPServer
from pathlib import Path
from runpy import run_path
from subprocess import check_output
from threading import Thread

from playwright.sync_api import expect, sync_playwright

HERE = Path(__file__).resolve().parent
Assets = run_path(str(HERE / 'rc88-generator-browser.py'))['Assets']


def exercise(browser, origin, width, rows):
    page = browser.new_page(viewport={'width': width, 'height': 850}, service_workers='block')
    page.set_default_timeout(8000)
    errors = []
    page.on('pageerror', lambda error: errors.append(str(error)))

    def local_only(route):
        if route.request.method == 'GET' and route.request.url.startswith(origin):
            return route.continue_()
        errors.append(route.request.url)
        route.abort()

    page.route('**/*', local_only)
    page.goto(origin)
    at = page.locator
    at('#vFormat').select_option('merge')
    at('#vLabBaseline summary').first.click()
    at('#vLabProfile').select_option('asm,ltm')
    at('#vUseLab').click()
    for index in (0, 12, 13):
        # Enabled twin, observed mismatch, then another disabled proposal.
        row = rows[index]
        at('#vMerge').fill(row['text'])
        expect(at('#vSave')).to_be_disabled()
        at('#vRun').click()
        expect(at('#vReview')).to_be_visible()
        expect(at('#vRun')).to_be_enabled()
        expect(at('#vItems')).to_contain_text('Accepted by the lab VE')
        expect(at('#vTx')).to_have_text('PASS')
        expect(at('#vNative')).to_have_text('Not run')
        expect(at('#vSend')).to_be_disabled()
        at('#vSave').click()
        report = page.evaluate('JSON.parse(window.downloads.at(-1).body)')
        assert report['tx']['change_report']['sha256']['proposal'] == row['sha256']
        assert report['tx']['rollback_gate']['verified'] and not report['sendable']
        note = at('#vItems').get_by_text('WAF blocking mode differs on readback', exact=True)
        if index == 12:
            expect(at('#vState')).to_have_text('Change blocked')
            expect(at('#vRisk')).to_have_text('WAF mode mismatch')
            expect(at('#vBack')).to_have_text('Model only')
            expect(note).to_be_visible()
            expect(note.locator('..')).to_contain_text('All four checks after applying it showed enabled')
            expect(note.locator('..')).to_contain_text('tmsh list asm policy /Common/qa_guard blocking-mode')
            assert note.locator('..').evaluate('el=>el.scrollWidth<=el.clientWidth+1')
            hold = report['wafReadback']
            assert hold['proposal'] == row['sha256'] and hold['blocked'] and not hold['deploymentEnabled']
            assert (hold['requested'], hold['observed'], hold['readings']) == ('disabled', 'enabled', 4)
            for selector in ['#vSaveUndo', '#vDownloadConf']:
                expect(at(selector)).to_be_disabled()
                at(selector).evaluate('button=>button.onclick()')
            assert page.evaluate('window.downloads.length') == 2
        else:
            expect(note).to_have_count(0)
            expect(at('#vSaveUndo')).to_be_enabled()
            expect(at('#vDownloadConf')).to_be_enabled()
            assert 'wafReadback' not in report
        at('[data-v=vConfig]').click()
    assert not errors, errors
    page.close()
    print(f'{width}px ASM readback hold, review export and both adjacent controls passed')


if __name__ == '__main__':
    fixtures = json.loads(check_output(['node', '--input-type=module', '-e',
        "import {asm34} from './rc34-asm.mjs'; console.log(JSON.stringify(asm34))"], cwd=HERE))
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as pw:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            browser = pw.chromium.launch(executable_path=os.environ['BROWSER'])
            for width in (1280, 375):
                exercise(browser, f'http://127.0.0.1:{server.server_port}/', width, fixtures)
            browser.close()
        finally:
            server.shutdown()
