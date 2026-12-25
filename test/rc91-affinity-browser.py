"""Browser checks for the RC.30 examples, paired command checks and historical limits."""
from http.server import ThreadingHTTPServer
import hashlib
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
    builder, generate = at('#vHttpBuilder'), at('#vHttpGenerate')
    listener, undo = at('#vHttpService'), at('#vHttpCase')
    review, trace, history = at('#vHttpReview'), at('#vAffinityTrace'), at('#vAffinityHistory')
    at('#vHttpBuilder > summary').click()
    expect(listener).to_have_value('original')
    expect(undo).to_be_enabled()
    undo.select_option('omit-server')
    builder.get_by_text('Preview setup and rollback', exact=True).click()
    rows = page.evaluate("""async () => (await import('./rc91-affinity-vectors.mjs')).affinityVectors()""")
    cases = {row['id']: row['commands'] for row in rows}
    samples = json.loads(Path(__file__).with_name('rc30-ltm-traffic.json').read_bytes())
    paired = json.loads(Path(__file__).with_name('rc91-ve-affinity.json').read_bytes())
    assert paired['validationOnly'] and paired['unchanged']
    assert paired['vectorDigest'] == hashlib.sha256(json.dumps(rows, separators=(',', ':')).encode()).hexdigest()
    assert paired['profiles'] == ['asm,ltm', 'apm,ltm']

    def check_history(kind):
        expect(history).to_contain_text('exact build, starting configuration and client addresses and ports were not recorded')
        expect(history).to_contain_text('no proposal hash')
        expect(history).to_contain_text('Historical clients cannot be matched to the synthetic request')
        keys = ['sourceInitial', 'source'] if kind == 'source' else ['fast']
        tables = history.locator('table')
        expect(tables).to_have_count(len(keys))
        total = 0
        for i, key in enumerate(keys):
            record = samples[key]
            assert not record['proposalVerified'] and record['mode'] == kind
            sample = record['samples'][0]
            counts = tables.nth(i).locator('tbody tr').evaluate_all(
                'rows=>rows.map(r=>[...r.cells].slice(1).map(c=>Number(c.textContent)))')
            assert counts == sample['sources']
            assert sum(map(sum, counts)) == sample['requests']
            total += sample['requests']
        if kind == 'source':
            expect(history).to_contain_text('4 persistence records')
        else:
            expect(history).to_contain_text('Each client received replies from both origins')
        return total

    def check_lab(kind):
        table = at('#vHttpLab > table tbody tr')
        expect(table).to_have_count(2)
        for row, key in enumerate([kind, kind + '-combined']):
            values = table.nth(row).evaluate('r=>[...r.cells].slice(1).map(c=>c.textContent)')
            for i, report in enumerate(paired['reports']):
                result, code = {k: (outcome, diagnostic) for k, outcome, diagnostic in report}[key]
                expected = 'Accepted' if result == 'ACCEPTED' else (
                    'Rejected · ' + code if result == 'MCPD_REJECTED' else 'Unconfirmed')
                assert values[i] == expected, (key, i, values, expected)
        expect(at('#vHttpLab details')).to_have_count(0)

    total = 0
    for mode in ('source', 'fast'):
        config.click()
        listener.select_option(mode)
        expect(items).to_be_empty()
        expect(undo).to_be_disabled()
        expect(undo).to_have_value('combined')
        expect(at('#vSave')).to_be_disabled()
        proposal, inverse = '\n'.join(cases[mode]), '\n'.join(cases[mode + '-combined'][8:])
        assert at('#vHttpSetup').text_content() == proposal
        assert at('#vHttpUndo').text_content() == inverse
        assert builder.evaluate('el=>el.scrollWidth<=el.clientWidth+1')
        if mode == 'source':
            generate.click()
        else:
            replace_draft(page, generate, False)
            expect(editor).to_have_value('\n'.join(cases['source']))
            at('#vRun').click()
            expect(at('#vInputError')).to_contain_text('differs from the editor')
            expect(review).to_have_count(0)
            replace_draft(page, generate, True)
        expect(review).to_be_visible()
        expect(editor).to_have_value(proposal)
        expect(at('#vLoadedUndoText')).to_have_text(inverse)
        expect(at('#vTx')).to_have_text('PASS')
        expect(at('#vBack')).to_have_text('Model only')
        expect(at('#vRisk')).to_have_text('Separate rollback')
        expect(at('#vState')).to_have_text('Review needed')
        expect(at('#vSend')).to_be_disabled()
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vHttpHistory')).to_have_count(0)
        expect(at('#vHttpTrace')).to_have_count(0)
        check_lab(mode)
        controls = page.evaluate("""async () => (await import('./rc91-affinity-data.mjs')).default.repairs""")
        expected_rejected = {row[0] for row in paired['reports'][0] if row[1] == 'MCPD_REJECTED'}
        assert set(controls) == expected_rejected
        at('#vAffinityComparisons > summary').click()
        expect(at('#vAffinityControl')).to_have_value(mode + '-combined')
        seen = at('#vAffinityComparisons').evaluate("""root=>{
            const select=root.querySelector('select');
            return Array.from(select.options,option=>{
                select.value=option.value;
                select.dispatchEvent(new Event('change'));
                return [option.value,option.label,root.querySelector('#vAffinityRejected').textContent,
                    root.querySelector('#vAffinityAlternative').textContent,
                    root.querySelector('#vAffinityAdvice').textContent,
                    [...root.querySelectorAll('tbody tr')].map(r=>[...r.cells].slice(1).map(c=>c.textContent)),
                    root.scrollWidth<=root.clientWidth+1];
            });
        }""")
        assert {row[0] for row in seen} == expected_rejected
        assert len({row[1] for row in seen}) == len(expected_rejected)
        for key, _, failed, fixed, advice, outcomes, fits in seen:
            assert fits, (width, key)
            alt = controls[key]['alternative']
            assert advice == controls[key]['reason'] and advice.strip()
            assert cases[key][:7] == cases[alt][:7] == cases[mode][:7]
            assert failed == '\n'.join(cases[key][7:])
            assert fixed == '\n'.join(cases[alt][7:])
            for j, report in enumerate(paired['reports']):
                by_id = {rid: (status, code) for rid, status, code in report}
                assert by_id[key] == ('MCPD_REJECTED', outcomes[0][j])
                assert by_id[alt][0] == 'ACCEPTED' and outcomes[1][j] == 'Accepted'
        expect(editor).to_have_value(proposal)
        expect(at('#vSend')).to_be_disabled()
        expect(trace).to_contain_text('Default persistence /Common/source_addr' if mode == 'source'
                                      else 'FastHTTP · No persistence profile attached')
        expect(trace).to_contain_text('Candidates if healthy · A and B')
        expect(trace).to_contain_text('No outage is simulated')
        expect(trace).to_contain_text('No packets were sent')
        expect(trace).to_contain_text('cannot identify a persistence record')
        total += check_history(mode)
        assert review.evaluate('el=>el.scrollWidth<=el.clientWidth+1'), (width, mode)
        at('#vSave').click()
        report = page.evaluate('JSON.parse(window.downloads.at(-1).body)')
        tx = report['tx']
        assert report['httpReplay'] and not report['sendable'] and report['suppliedEdit']['verified']
        assert not tx.get('flow') and not tx['applied'] and not tx['native_verified'] and tx['strict']
        assert tx['rollback_gate']['verified'] and tx['rollback_gate']['source'] == 'supplied'
        assert tx['manual_rollback']['matches_baseline']
        for key, value in [('proposal', proposal), ('rollback', inverse)]:
            assert tx['change_report']['sha256'][key] == hashlib.sha256(value.encode()).hexdigest()
    assert total == 96
    config.click()
    # Even an edit that exactly matches another known draft loses this binding.
    editor.fill('\n'.join(cases['source']))
    expect(items).to_be_empty()
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(review).to_have_count(0)
    expect(at('#vBack')).to_have_text('Blocked')
    expect(at('#vSend')).to_be_disabled()
    expect(items).to_contain_text('The HTTP example changed')
    config.click()
    editor.fill('\n'.join(cases['fast']))
    at('#vFile').set_input_files({'name':'local.conf','mimeType':'text/plain','buffer':
        b'#TMSH-VERSION: 17.5.1.6\nsys global-settings { hostname local.example.invalid }\n'})
    expect(at('#vBaseline')).to_contain_text('local.conf')
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(review).to_have_count(0)
    expect(at('#vSend')).to_be_disabled()
    config.click()
    listener.select_option('original')
    expect(undo).to_be_enabled()
    replace_draft(page, generate, True)
    expect(at('#vHttpHistory')).to_be_visible()
    expect(history).to_have_count(0)
    expect(trace).to_have_count(0)
    assert not errors, errors
    page.close()
    print(width, 'passed two listeners, 96 archived replies, paired validation and editor isolation', flush=True)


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
