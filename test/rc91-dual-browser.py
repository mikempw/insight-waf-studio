"""Separate modeled priority activation, paired command checks and RC.32 replies."""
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


def read(name):
    return json.loads(Path(__file__).with_name(name).read_bytes())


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
    review, trace, history = at('#vHttpReview'), at('#vDualTrace'), at('#vDualHistory')
    at('#vHttpBuilder > summary').click()
    expect(listener).to_have_value('original')
    assert listener.evaluate('el=>[...el.options].map(o=>o.value)') == ['original','source','fast','four','six']
    undo.select_option('omit-client')
    builder.get_by_text('Preview setup and rollback', exact=True).click()
    rows = page.evaluate("""async () => (await import('./rc91-dual-vectors.mjs')).dualVectors()""")
    cases = {row['id']: row['commands'] for row in rows}
    samples = read('rc32-traffic.json')
    paired = read('rc91-ve-dual.json')
    assert paired['validationOnly'] and paired['unchanged'] and not paired['rollbackVerified']
    assert paired['vectorDigest'] == hashlib.sha256(json.dumps(rows, separators=(',', ':')).encode()).hexdigest()
    assert paired['profiles'] == ['asm,ltm', 'apm,ltm']
    reports = [{name:(outcome,code) for name,outcome,code in report} for report in paired['reports']]
    repairs = page.evaluate("""async () => (await import('./rc91-dual-data.mjs')).default.repairs""")

    def counts(traffic):
        return [traffic.count('A'),traffic.count('B')]

    def cells(table):
        return table.locator('tbody tr').evaluate_all('rows=>rows.map(r=>[...r.cells].map(c=>c.textContent))')

    def check_history(mode):
        expect(history).to_contain_text('archive lacks the exact build')
        if mode == 'six':
            history.locator('summary').click()
            expect(history).to_contain_text('first IPv6 failback check failed')
            expect(history).to_contain_text('18 seconds')
            expect(history).to_contain_text('21-second check')
            order = ['ipv6Initial','ipv6Timing','ipv6']
        else:
            expect(history).to_contain_text('No recovery time was recorded')
            expect(history).not_to_contain_text('IPv6')
            order = ['ipv4']
        tables = history.locator('table')
        expect(tables).to_have_count(len(order))
        for i, key in enumerate(order):
            observed = samples[key]
            actual = cells(tables.nth(i))
            assert [list(map(int,row[-2:])) for row in actual] == [counts(s) for s in observed['samples']]
            if key == 'ipv6Initial':
                assert actual[2][0] == 'Return + 18 s' and actual[2][-2:] == ['6','2']
            if key == 'ipv6':
                assert [row[:2] for row in actual[2:]] == [[str(p['seconds'])+' s',str(p['current'])] for p in observed['probes']]

    def check_controls(mode):
        body = at('#vDualComparisons')
        body.locator('summary').click()
        expect(at('#vDualControl')).to_have_value(mode+'-combined')
        rendered = body.evaluate("""root=>{
            const select=root.querySelector('select');
            return Array.from(select.options,option=>{
                select.value=option.value;
                select.dispatchEvent(new Event('change'));
                return [option.value,option.label,root.querySelector('#vDualRejected').textContent,
                    root.querySelector('#vDualAlternative').textContent,
                    root.querySelector('#vDualAdvice').textContent,
                    [...root.querySelectorAll('tbody tr')].map(r=>[...r.cells].slice(1).map(c=>c.textContent)),
                    root.scrollWidth<=root.clientWidth+1];
            });
        }""")
        assert {row[0] for row in rendered} == set(repairs)
        assert len({row[1] for row in rendered}) == len(repairs)
        for key, _, failed, fixed, advice, outcomes, fits in rendered:
            assert fits, (key, width)
            alt = repairs[key]['alternative']
            assert advice == repairs[key]['reason'] and advice.strip()
            before, after = cases[key], cases[alt]
            skip = 0
            while skip < min(len(before),len(after))-1 and before[skip] == after[skip]:
                skip += 1
            assert failed == '\n'.join(before[skip:]) and fixed == '\n'.join(after[skip:])
            for i, report in enumerate(reports):
                assert report[key] == ('MCPD_REJECTED', outcomes[0][i])
                assert report[alt][0] == 'ACCEPTED' and outcomes[1][i] == 'Accepted'

    for mode in ('four','six'):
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
        if mode == 'four':
            generate.click()
        else:
            replace_draft(page, generate, False)
            expect(editor).to_have_value('\n'.join(cases['four']))
            at('#vRun').click()
            expect(at('#vInputError')).to_contain_text('differs from the editor')
            expect(review).to_have_count(0)
            replace_draft(page, generate, True)
        expect(review).to_be_visible()
        expect(editor).to_have_value(proposal)
        expect(at('#vLoadedUndoText')).to_have_text(inverse)
        expect(at('#vTx')).to_have_text('PASS')
        expect(at('#vBack')).to_have_text('Model only')
        expect(at('#vState')).to_have_text('Review needed')
        expect(at('#vSend')).to_be_disabled()
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vHttpHistory')).to_have_count(0)
        expect(at('#vAffinityHistory')).to_have_count(0)
        expect(trace).to_contain_text('198.18.77.3:80' if mode=='four' else '[2001:db8:77::3]:80')
        expect(trace).to_contain_text('active group and failback time are unknown')
        expect(trace).not_to_contain_text('seconds')
        assert cells(trace.locator('table')) == [['A','10','Active','Offline'],['B','5','Standby','Active']]
        lab = cells(at('#vHttpLab > table'))
        for i, key in enumerate([mode,mode+'-combined']):
            for j, report in enumerate(reports):
                verdict,code = report[key]
                assert lab[i][j+1] == ('Accepted' if verdict=='ACCEPTED' else 'Rejected · '+code)
        check_history(mode)
        check_controls(mode)
        assert review.evaluate('el=>el.scrollWidth<=el.clientWidth+1'), (width, mode)
        expect(editor).to_have_value(proposal)
        expect(at('#vSend')).to_be_disabled()
        at('#vSave').click()
        saved = page.evaluate('JSON.parse(window.downloads.at(-1).body)')
        tx = saved['tx']
        assert saved['httpReplay'] and not saved['sendable'] and saved['suppliedEdit']['verified']
        assert not tx.get('flow') and not tx['applied'] and not tx['native_verified'] and tx['strict']
        assert tx['rollback_gate']['verified'] and tx['rollback_gate']['source'] == 'supplied'
        assert tx['manual_rollback']['matches_baseline']
        for key, value in [('proposal', proposal), ('rollback', inverse)]:
            assert tx['change_report']['sha256'][key] == hashlib.sha256(value.encode()).hexdigest()
    config.click()
    editor.fill('\n'.join(cases['four']))
    expect(items).to_be_empty()
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(review).to_have_count(0)
    expect(at('#vBack')).to_have_text('Blocked')
    expect(items).to_contain_text('The HTTP example changed')
    config.click()
    editor.fill('\n'.join(cases['six']))
    at('#vFile').set_input_files({'name':'local.conf','mimeType':'text/plain','buffer':
        b'#TMSH-VERSION: 17.5.1.6\nsys global-settings { hostname local.example.invalid }\n'})
    expect(at('#vBaseline')).to_contain_text('local.conf')
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(review).to_have_count(0)
    expect(at('#vSend')).to_be_disabled()
    config.click()
    listener.select_option('source')
    replace_draft(page, generate, True)
    expect(at('#vAffinityHistory')).to_be_visible()
    expect(history).to_have_count(0)
    expect(trace).to_have_count(0)
    assert not errors, errors
    page.close()
    print(width, 'passed IPv4/IPv6 priority groups, failback samples and',len(repairs),'paired alternatives', flush=True)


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
