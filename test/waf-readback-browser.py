"""Exercise the recorded ASM readback hold with Chrome and the bundled worker."""
import json
import os
from hashlib import sha256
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
    disabled = rows[12]['text']
    standalone = disabled.splitlines()[1] + '\n'
    cases = [
        (rows[0]['text'], 'none'),
        (disabled, 'hold'),
        (rows[13]['text'], 'caution'),
        (standalone, 'detached'),
        (standalone.rstrip(), 'caution'),
        (disabled.rstrip(), 'caution'),
        (disabled.replace('blocking-mode disabled', '# { old rule\n    blocking-mode disabled'), 'caution'),
        (disabled.replace('blocking-mode disabled', '# } old rule\n    blocking-mode disabled'), 'caution'),
        (rows[0]['text'].replace('blocking-mode enabled', '# { blocking-mode disabled }\n    blocking-mode enabled'), 'none'),
        (disabled.replace('blocking-mode disabled', '\n    blocking-mode\t  disabled\n   '), 'caution'),
        (rows[0]['text'].replace('blocking-mode enabled', 'blocking-mode enabled # blocking-mode disabled\n   '), 'none'),
    ]
    for i, (proposal, outcome) in enumerate(cases):
        at('#vMerge').fill(proposal)
        expect(at('#vSave')).to_be_disabled()
        at('#vRun').click()
        expect(at('#vReview')).to_be_visible()
        expect(at('#vRun')).to_be_enabled()
        if i < 3:
            expect(at('#vItems')).to_contain_text('Accepted by the lab VE')
        expect(at('#vTx')).to_have_text('PASS')
        expect(at('#vNative')).to_have_text('Not run')
        expect(at('#vSend')).to_be_disabled()
        at('#vSave').click()
        report = page.evaluate('JSON.parse(window.downloads.at(-1).body)')
        digest = sha256(proposal.encode()).hexdigest()
        assert report['tx']['change_report']['sha256']['proposal'] == digest
        assert report['tx']['rollback_gate']['verified'] and not report['sendable']
        note = at('#vItems').get_by_text('WAF blocking mode differs on readback', exact=True)
        caution = at('#vItems').get_by_text('Confirm WAF blocking mode', exact=True)
        if outcome in ('hold', 'detached'):
            detached = outcome == 'detached'
            expect(caution).to_have_count(0)
            expect(at('#vState')).to_have_text('Change blocked')
            expect(at('#vRisk')).to_have_text('WAF mode mismatch')
            expect(at('#vBack')).to_have_text('Model only')
            expect(note).to_be_visible()
            expect(note.locator('..')).to_contain_text('One ASM + LTM lab VE' if detached else 'Both ASM + LTM lab VEs')
            expect(note.locator('..')).to_contain_text('enabled in TMSH and enforcementMode set to blocking in the full JSON policy export')
            expect(note.locator('..')).to_contain_text('tmsh list asm policy /Common/qa_guard blocking-mode')
            assert note.locator('..').evaluate('el=>el.scrollWidth<=el.clientWidth+1')
            hold = report['wafReadback']
            expected_digest = '00bb8c61a50011604299a3d3affe43244ab82af6f0ee0135b67772752986b1cf' if detached else rows[12]['sha256']
            assert hold['proposal'] == digest == expected_digest and hold['blocked'] and not hold['deploymentEnabled']
            assert (hold['requested'], hold['observed'], hold['readings']) == ('disabled', 'enabled', 2 if detached else 4)
            assert hold['targets'] == (1 if detached else 2) and hold['exportModeCompared'] and hold['enforcementMode'] == 'blocking'
            assert not hold['trafficVerified'] and 'wafModeCaution' not in report
            for selector in ['#vSaveUndo', '#vDownloadConf']:
                expect(at(selector)).to_be_disabled()
                at(selector).evaluate('button=>button.onclick()')
            assert page.evaluate('window.downloads.length') == i + 1
        else:
            expect(note).to_have_count(0)
            expect(at('#vSaveUndo')).to_be_enabled()
            expect(at('#vDownloadConf')).to_be_enabled()
            assert 'wafReadback' not in report
            if outcome == 'caution':
                expect(caution).to_be_visible()
                expect(at('#vState')).to_have_text('Review needed')
                expect(at('#vRisk')).to_have_text('Check WAF mode')
                assert 'Merge acceptance alone cannot confirm' in report['wafModeCaution']
                expect(at('#vItems')).not_to_contain_text('both reported enabled')
            else:
                expect(caution).to_have_count(0)
                assert 'wafModeCaution' not in report
        if outcome != 'none':
            expect(at('#vItems')).to_contain_text('creating a detached policy produced disabled mode')
            expect(at('#vItems')).to_contain_text('Check the policy attachment separately')
            expect(at('#vItems')).to_contain_text('test allowed and violating requests')
        at('[data-v=vConfig]').click()
    assert not errors, errors
    page.close()
    print(f'{width}px ASM paired readback hold, export, adjacent proposals and whitespace cases passed')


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
