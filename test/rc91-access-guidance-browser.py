"""Independent access drafts stay model-only through the ordinary offline editor."""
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
    rows = json.loads(subprocess.check_output([
        'node', '--input-type=module', '-e',
        "import {accessprobeCases} from './rc91-accessprobe-cases.mjs';"
        "process.stdout.write(JSON.stringify(accessprobeCases()));"
    ], cwd=TEST))
    first, second = json.loads((TEST / 'rc91-ve-matrix-accessprobe.json').read_bytes())['reports']
    assert first == second and len(first) == len(rows) == 60
    return [(r, result[1]) for r, result in zip(rows, first, strict=True) if result[0] == 0]


def exercise(browser, origin, width, profile, rows):
    page = browser.new_page(viewport={'width': width, 'height': 850}, service_workers='block')
    page.set_default_timeout(8000)
    errors = []
    page.on('pageerror', lambda e: errors.append(str(e)))

    def local_only(route):
        request = route.request
        if request.method == 'GET' and request.url.startswith(origin + '/') and '?' not in request.url:
            return route.continue_()
        errors.append('Unexpected network request')
        route.abort()

    page.route('**/*', local_only)
    page.goto(origin + '/')
    at = page.locator
    at('#vFormat').select_option('merge')
    at('#vLabBaseline > summary').click()
    at('#vLabProfile').select_option(profile)
    at('#vUseLab').click()
    expect(at('#vBaseline')).to_contain_text(profile.upper().replace(',', ' + '))
    editor, items = at('#vMerge'), at('#vItems')
    passes = warnings = 0
    for row, outcome in rows:
        i = row['index']
        editor.fill(row['text'])
        expect(items).to_be_empty()
        at('#vRun').click()
        expect(at('#vReview')).to_be_visible()
        expect(at('#vState')).to_have_text('Change blocked')
        expect(at('#vRisk')).to_have_text('BLOCK')
        expect(items).to_contain_text('Appliance outcome unknown')
        expect(items).to_contain_text('Check the access path')
        shown = items.inner_text()
        for claim in ['Accepted by the lab VE', 'Rejected by MCPD', 'Recorded appliance result',
                      'Rehearse rollback offline', 'The lab recorded a warning']:
            assert claim not in shown, (i, claim)
        assert ('Check the WAF attachment' in shown) == (i >= 40)
        assert ('Test the iRule' in shown) == (20 <= i < 40)
        assert ('Check the logout page' in shown) == (i % 20 == 4)
        assert ('Choose an APM log setting' in shown) == (outcome == 'APM_LOG_WARNING')
        if outcome == 'APM_LOG_WARNING':
            warnings += 1
            assert 'log-settings { /Common/default-log-setting }' in shown
        if i >= 40 or profile == 'asm,ltm':
            assert ('choose APM + ASM + LTM' if i >= 40 else 'choose APM + LTM') in shown
        else:
            assert 'Check the modeled baseline' not in shown
        modeled = profile == 'apm,ltm' and i < 40 and i % 20 not in (4, 19)
        passes += modeled
        expect(at('#vTx')).to_have_text('PASS' if modeled else 'REVIEW')
        expect(at('#vBack')).to_have_text('Verified' if modeled else 'Blocked')
        assert ('Modeled removal only' if modeled else 'Verify APM recovery') in shown
        for control in ['vSaveUndo', 'vSend', 'vDownloadConf']:
            expect(at('#' + control)).to_be_disabled()
        assert items.evaluate('e=>e.scrollWidth<=e.clientWidth+1')
        expect(editor).to_have_value(row['text'])
        at('#vSave').click()
        proof = page.evaluate("JSON.parse(window.downloads.at(-1).body).recordedMerge")
        assert 'record' not in proof and not proof['match'] and not proof['eligible']
        assert proof['comparison']['source'] == 'MODEL_ONLY'
        assert proof['comparison']['reason'] == 'NO_MATCH'
        assert proof['comparison']['nativeVerified'] is False
        assert proof['comparison']['deploymentEnabled'] is False
        at('[data-v=vConfig]').click()
    assert len(rows) == 30 and warnings == 3 and passes == (16 if profile == 'apm,ltm' else 0)
    assert not errors, errors
    page.close()
    print(width, profile, 'passed 27 independent drafts and 3 logging warnings', flush=True)


if __name__ == '__main__':
    rows = samples()
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as p:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            browser = p.chromium.launch(executable_path=os.environ['BROWSER'])
            for width, profile in [(375, 'apm,ltm'), (1280, 'asm,ltm')]:
                exercise(browser, f'http://127.0.0.1:{server.server_port}', width, profile, rows)
            browser.close()
        finally:
            server.shutdown()
