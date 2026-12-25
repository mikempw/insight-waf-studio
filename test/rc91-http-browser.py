"""Check fixed HTTP replay against raw paired command results and earlier TMM counts."""
import hashlib
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
from runpy import run_path
from threading import Thread
from playwright.sync_api import expect, sync_playwright

fixtures = run_path(str(Path(__file__).with_name('rc91-matrix-browser.py')))
Assets, replace_draft = fixtures['Assets'], fixtures['replace_draft']


def exercise(browser, origin, width):
    page = browser.new_page(viewport={'width': width, 'height': 850}, service_workers='block')
    page.set_default_timeout(8000)
    errors = []
    page.on('pageerror', lambda e: errors.append(str(e)))

    def local_only(route):
        req = route.request
        if req.method == 'GET' and req.url.startswith(origin.rstrip('/') + '/') and '?' not in req.url:
            return route.continue_()
        errors.append('Unexpected network request')
        route.abort()

    page.route('**/*', local_only)
    page.goto(origin)
    at = page.locator
    config, editor, items = at('[data-v=vConfig]'), at('#vBatch'), at('#vItems')
    builder, choice, generate = at('#vHttpBuilder'), at('#vHttpCase'), at('#vHttpGenerate')
    review, history = at('#vHttpReview'), at('#vHttpHistory')
    at('#vFormat').select_option('merge')
    expect(builder).to_be_hidden()
    at('#vFormat').select_option('tmsh')
    at('#vHttpBuilder > summary').click()
    expect(choice).to_have_value('combined')
    builder.get_by_text('Preview setup and rollback', exact=True).click()
    rows = page.evaluate("""async () => (await import('./rc91-http-vectors.mjs')).httpVectors()""")
    vectors = {row['id']: row['commands'] for row in rows}
    forward = '\n'.join(vectors['forward'])
    assert len(vectors['forward']) == 8 and len(vectors['combined']) == 16
    assert at('#vHttpSetup').text_content() == forward
    ids = ['combined', *[key for key in vectors if key.startswith('omit-')]]
    assert len(ids) == 9 and choice.evaluate('el=>[...el.options].map(o=>o.value)') == ids
    historical = json.loads(Path(__file__).with_name('rc29-traffic.json').read_bytes())
    arrays = [vectors['forward'], vectors['combined'][8:]]
    assert hashlib.sha256(json.dumps(arrays, separators=(',', ':')).encode()).hexdigest() == historical['fixtureSHA256']
    lab = json.loads(Path(__file__).with_name('rc91-ve-http.json').read_bytes())
    assert lab['validationOnly'] and lab['unchanged']
    assert hashlib.sha256(json.dumps(rows, separators=(',', ':')).encode()).hexdigest() == lab['vectorDigest']
    assert lab['profiles'] == ['asm,ltm', 'apm,ltm']

    def paired(key):
        values = []
        for report in lab['reports']:
            outcome, detail = {k: (state, code) for k, state, code in report}[key]
            values.append('Accepted' if outcome == 'ACCEPTED' else
                          'Rejected · ' + detail if outcome == 'MCPD_REJECTED' else 'Unconfirmed')
        return values

    def check_receipts(key):
        cells = at('#vHttpLab > table tbody tr').evaluate_all('rows=>rows.map(r=>[...r.cells].map(c=>c.textContent))')
        assert cells[0][1:] == paired('forward')
        assert cells[1][1:] == paired(key)
        expect(at('#vHttpLab')).to_contain_text('Both VEs rejected setup and undo together')
        if key == 'omit-virtual':
            expect(at('#vHttpLab')).to_contain_text('The rejection codes differ between profiles')
        if key == 'combined':
            expect(at('#vRisk')).to_have_text('Separate rollback')
            expect(history).to_contain_text('original baseline and exact client request were not retained')
            expect(history).to_contain_text('modeled candidates match')
            for i, run in enumerate(historical['runs']):
                rows = history.locator('table').nth(i).locator('tbody tr')
                actual = rows.evaluate_all('rows=>rows.map(r=>[...r.cells].slice(1).map(c=>Number(c.textContent)))')
                assert actual == [run[phase] for phase in ('baseline', 'outage', 'recovered')]
            at('#vHttpLab summary').click()
            for i, suffix in enumerate(['one', 'two', 'three', 'four', 'five', 'six', 'seven']):
                for j in range(2):
                    row = at('#vHttpLab details table').nth(j).locator('tbody tr').nth(i)
                    result = row.evaluate('r=>[...r.cells].slice(1).map(c=>c.textContent)')
                    assert result == [paired('prefix-' + suffix)[j], paired('undo-' + suffix)[j]]
        else:
            expect(history).to_have_count(0)
            if paired(key) == ['Accepted', 'Accepted']:
                expect(at('#vHttpLab')).to_contain_text('leaves changes behind')
        expect(at('#vHttpTrace')).to_contain_text('Before setup · No matching listener')
        expect(at('#vHttpTrace')).to_contain_text('After setup · qa_vip → qa_origin')
        origins = at('#vHttpTrace table tbody tr').evaluate_all('rows=>rows.map(r=>[...r.cells].map(c=>c.textContent))')
        assert origins == [['A · 198.18.78.4:8443', 'Eligible', 'Excluded'],
                           ['B · 198.18.78.5:8443', 'Eligible', 'Eligible']]
        if key == 'omit-server':
            expect(at('#vHttpTrace')).to_contain_text('the configuration does not')
            expect(at('#vHttpRollback')).to_contain_text('net vlan /Common/qa_server')

    editor.fill('modify ltm node /Common/my_node connection-limit 123')
    replace_draft(page, generate, False)
    expect(editor).to_have_value('modify ltm node /Common/my_node connection-limit 123')
    for key in ids:
        config.click()
        choice.select_option(key)
        expect(items).to_be_empty()
        expect(at('#vSave')).to_be_disabled()
        undo = '\n'.join(vectors[key][8:])
        assert at('#vHttpUndo').text_content() == undo
        assert builder.evaluate('el=>el.scrollWidth<=el.clientWidth+1'), width
        if key == 'omit-virtual':
            replace_draft(page, generate, False)
            expect(editor).to_have_value(forward)
            at('#vRun').click()
            expect(at('#vInputError')).to_contain_text('differs from the editor')
            expect(items).to_be_empty()
        replace_draft(page, generate, True)
        expect(review).to_be_visible()
        expect(editor).to_have_value(forward)
        assert at('#vLoadedUndoText').text_content() == undo
        expect(at('#vBaseline')).to_contain_text('Synthetic HTTP lab')
        expect(at('#vSend')).to_be_disabled()
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vDownloadConf')).to_be_disabled()
        ok = key == 'combined'
        expect(at('#vBack')).to_have_text('Model only' if ok else 'Blocked')
        expect(at('#vState')).to_have_text('Review needed' if ok else 'Change blocked')
        expect(at('#vTx')).to_have_text('PASS' if ok else 'FAIL')
        at('#vSave').click()
        saved = page.evaluate('JSON.parse(window.downloads.at(-1).body)')
        tx = saved['tx']
        assert saved['httpReplay'] and not saved['sendable'] and saved['suppliedEdit']['verified'] is ok
        assert tx['strict'] and not tx['applied'] and not tx['native_verified']
        assert tx['rollback_gate']['source'] == 'supplied' and tx['rollback_gate']['verified'] is ok
        assert not tx.get('flow') and not saved.get('device')
        assert tx['manual_rollback']['matches_baseline'] is ok
        if not ok:
            assert tx['manual_rollback']['residual_objects']
        hashes = tx['change_report']['sha256']
        for name, value in [('proposal', forward), ('rollback', undo)]:
            assert hashes[name] == hashlib.sha256(value.encode()).hexdigest()
        check_receipts(key)
        assert review.evaluate('el=>el.scrollWidth<=el.clientWidth+1'), (width, key)
    config.click()
    choice.select_option('combined')
    replace_draft(page, generate, True)
    expect(review).to_be_visible()
    config.click()
    editor.fill(forward.replace('type automap', 'type none'))
    expect(items).to_be_empty()
    expect(at('#vSave')).to_be_disabled()
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(review).to_have_count(0)
    expect(items).to_contain_text('The HTTP example changed')
    expect(at('#vSend')).to_be_disabled()
    config.click()
    editor.fill(forward)
    at('#vFile').set_input_files({'name':'local.conf','mimeType':'text/plain', 'buffer':
        b'#TMSH-VERSION: 17.5.1.6\nsys global-settings { hostname local.example.invalid }\n'})
    expect(at('#vBaseline')).to_contain_text('local.conf')
    expect(at('#vLoadedUndo')).to_be_hidden()
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(review).to_have_count(0)
    expect(items).not_to_contain_text('Observed HTTP replies')
    expect(at('#vSend')).to_be_disabled()
    assert not errors, errors
    page.close()
    print(width, 'passed paired commands, 8 rollback omissions, HTTP outage candidates and input isolation', flush=True)


if __name__ == '__main__':
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as pw:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            browser = pw.chromium.launch(executable_path=os.environ['BROWSER'])
            for size in (320, 1280):
                exercise(browser, f'http://127.0.0.1:{server.server_port}/', size)
            browser.close()
        finally:
            server.shutdown()
