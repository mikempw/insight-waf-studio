"""Check configured DNS relationships, paired lab evidence and review holds."""
import hashlib
import json
from http.server import ThreadingHTTPServer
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
        request = route.request
        if request.method == 'GET' and request.url.startswith(origin.rstrip('/') + '/') and '?' not in request.url:
            return route.continue_()
        errors.append('Unexpected network request')
        route.abort()

    page.route('**/*', local_only)
    page.goto(origin)
    at = page.locator
    config, editor, items = at('[data-v=vConfig]'), at('#vMerge'), at('#vItems')
    group, case = at('#vSitesGroup'), at('#vSitesCase')
    builder, generate = at('#vSitesBuilder'), at('#vSitesGenerate')
    diagram, preview = at('#vSitesMap'), at('#vSitesPreview')
    review = at('#vSitesReview')
    profile = 'asm,ltm' if width == 1280 else 'apm,ltm'
    at('#vFormat').select_option('merge')
    at('#vSitesBuilder > summary').click()
    at('#vSitesProfile').select_option(profile)
    expect(case).to_have_value('dns-standard')
    expect(diagram).to_contain_text('Wide IP · site91.example.invalid')
    expect(diagram).to_contain_text('GTM is absent')
    expect(diagram).to_contain_text('DNS A records carry addresses only')
    expect(diagram).to_contain_text('There is no local HTTPS listener')
    builder.get_by_text('Preview configuration', exact=True).click()
    catalogs = page.evaluate("""async () => ({
        sites:(await import('./rc91-sites-examples.mjs')).sitesExamples(),
        queries:(await import('./rc91-queries-examples.mjs')).queriesExamples()
    })""")
    rows = [row for examples in catalogs.values() for row in examples]
    texts = {row['id']: row['text'] for row in rows}
    rendered = builder.evaluate("""el=>{
        const group=el.querySelector('#vSitesGroup'), choice=el.querySelector('#vSitesCase'), list=[];
        for(const scope of group.options){
            group.value=scope.value;
            group.dispatchEvent(new Event('change'));
            for(const option of choice.options){
                choice.value=option.value;
                choice.dispatchEvent(new Event('change'));
                list.push([choice.value, el.querySelector('#vSitesPreview').textContent,
                    el.querySelector('#vSitesMap').innerText, el.scrollWidth<=el.clientWidth+1]);
            }
        }
        return list;
    }""")
    assert len(rendered) == len(texts) == 102
    labels = {'missing-dc': 'Missing data center', 'missing-monitor': 'Missing monitor',
              'missing-virtual': 'Missing virtual server', 'missing-server': 'Missing server',
              'wrong-member': 'Missing virtual server', 'missing-pool': 'missing pool',
              'east-only': 'No west failover', 'duplicate-member': 'member is repeated',
              'duplicate-order': 'Both members have order 0', 'monitorless': 'No explicit monitor',
              'west-first': 'site91_west_host · order 0', 'prober': '198.51.100.110',
              'round-robin': 'round-robin', 'query-both':'site91_query → dns',
              'query-tcp':'TCP only', 'query-udp':'UDP only', 'query-builtins':'profiles tcp + dns',
              'query-late':'site91_query → dns', 'query-parent':'Missing DNS parent',
              'query-missing':'Missing DNS profile', 'query-tcp-udp':'Transport mismatch',
              'query-udp-tcp':'Transport mismatch', 'query-duplicate':'Duplicate TCP endpoint',
              'query-shift':'203.0.113.53:5353', 'query-alternate':'203.0.113.54:53'}
    for name, text, summary, fits in rendered:
        assert fits and text == texts[name], (name, width)
        service, key = name.split('-', 1)
        assert 'remain untested' in summary
        if key in labels:
            assert labels[key] in summary, (name, summary)
        assert ('DNS query listeners' in summary) == key.startswith('query-')
        if key.startswith('query-'):
            assert 'Query destinations are separate' in summary
            assert ('UDP · ' in summary) == (key not in ('query-tcp','query-duplicate'))
            assert ('TCP · ' in summary) == (key != 'query-udp')
        assert ('192.0.2.111:8080' in summary) == (service != 'dns')
        assert ('site91_guard' in summary) == (service == 'waf')
        assert ('ASM is also absent' in summary) == (service == 'waf' and profile == 'apm,ltm')
        if key.startswith('mismatch-'):
            assert ('mismatch' in summary) == (service != 'dns')
            assert ('198.51.100.113:443' if key == 'mismatch-address' else '198.51.100.111:8443') in summary

    def pending():
        expect(at('#vPendingMerge')).to_be_visible()
        expect(items).to_be_empty()
        expect(review).to_have_count(0)
        expect(at('#vFlow')).to_have_count(0)
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vDownloadConf')).to_be_disabled()

    def select(name):
        config.click()
        service = name.split('-')[0]
        if service != group.input_value():
            variant = case.input_value().split('-', 1)[1]
            group.select_option(service)
            expect(case).to_have_value(service + '-' + variant)
        if case.input_value() != name:
            case.select_option(name)
        pending()
        assert preview.text_content() == texts[name]

    def shown(name):
        expect(at('#vReview')).to_be_visible()
        expect(review).to_be_visible()
        expect(editor).to_have_value(texts[name])
        expect(review).to_contain_text('GTM is absent')
        expect(review).to_contain_text('remain untested')
        assert diagram.text_content() == review.locator('section').text_content()
        assert review.evaluate('e=>e.scrollWidth<=e.clientWidth+1'), (width, name)
        expect(at('#vSend')).to_be_disabled()
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vDownloadConf')).to_be_disabled()
        expect(at('#vBack')).to_have_text('Blocked')

    def verify(name):
        select(name)
        replace_draft(page, generate, True)
        shown(name)

    select('dns-standard')
    generate.click()
    shown('dns-standard')
    expect(at('#vFlow')).to_have_count(0)
    select('ltm-standard')
    replace_draft(page, generate, False)
    pending()
    expect(editor).to_have_value(texts['dns-standard'])
    at('#vRun').click()
    expect(at('#vReview')).to_be_hidden()
    replace_draft(page, generate, True)
    shown('ltm-standard')
    for name in ('ltm-mismatch-address', 'waf-mismatch-port', 'ltm-east-only', 'waf-query-both'):
        verify(name)
        at('#vFlow > summary').click()
        expect(at('#vFlowDestination')).to_have_value('198.51.100.111')
        expect(at('#vFlowPort')).to_have_value('443')
        expect(at('#vFlowHostname')).to_have_value('site91.example.invalid')
        at('#vFlowRun').click()
        expect(at('#vFlowAfter')).to_be_visible()
        expect(at('#vSend')).to_be_disabled()
        expect(at('#vBack')).to_have_text('Blocked')
    config.click()
    edited = texts['ltm-standard'].replace('192.0.2.111', '192.0.2.120')
    editor.fill(edited)
    expect(items).to_be_empty()
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(review).to_have_count(0)
    expect(items).not_to_contain_text('Accepted by the lab VE')
    expect(items).not_to_contain_text('Rejected by MCPD')
    at('#vFlow > summary').click()
    expect(at('#vFlowDestination')).to_have_value('198.51.100.91')
    # Even byte-identical proposals lose sample endpoints and evidence on
    # arbitrary uploaded baselines.
    config.click()
    editor.fill(texts['ltm-standard'])
    at('#vFile').set_input_files({'name':'local.conf','mimeType':'text/plain', 'buffer':
        b'#TMSH-VERSION: 17.5.1.6\nsys global-settings { hostname local.example.invalid }\n'})
    expect(at('#vBaseline')).to_contain_text('local.conf')
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(review).to_have_count(0)
    expect(items).not_to_contain_text('Recorded appliance result')
    at('#vFlow > summary').click()
    expect(at('#vFlowDestination')).to_have_value('198.51.100.91')
    results = {}
    for part, inputs in catalogs.items():
        receipt = json.loads(Path(__file__).with_name(f'rc91-ve-matrix-{part}.json').read_bytes())
        assert receipt['validationOnly'] and receipt['unchanged'] and not receipt['rollbackVerified']
        hashes = [hashlib.sha256(row['text'].encode()).hexdigest() for row in inputs]
        assert receipt['inputs'] == hashlib.sha256(json.dumps(hashes, separators=(',', ':')).encode()).hexdigest()
        left, right = receipt['reports']
        for row, a, b in zip(inputs, left, right, strict=True):
            assert a == b, row['id']
            results[row['id']] = a
    corrections = 0
    for name, observation in results.items():
        outcome = observation[1]
        verify(name)
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vSend')).to_be_disabled()
        if outcome == 'ACCEPTED':
            expect(items).to_contain_text('Accepted by the lab VE')
            if name in ('dns-standard', 'ltm-standard', 'waf-standard'):
                items.get_by_role('button', name='Rehearse rollback offline').click()
                expect(items).to_contain_text('An incomplete inverse failed as expected', timeout=15000)
                expect(items).to_contain_text('live rollback is unverified')
                expect(at('#vSaveUndo')).to_be_disabled()
                expect(at('#vBack')).to_have_text('Blocked')
            continue
        assert outcome in ('INPUT_REJECTED', 'SYNTAX_REJECTED', 'MCPD_REJECTED')
        expect(at('#vState')).to_have_text('Change blocked')
        expect(items).to_contain_text({'INPUT_REJECTED':'Input rejected', 'SYNTAX_REJECTED':'Syntax rejected',
                                      'MCPD_REJECTED':'Rejected by MCPD'}[outcome])
        target = name.split('-')[0] + ('-query-both' if '-query-' in name else '-standard')
        assert results[target][1] == 'ACCEPTED'
        if outcome == 'MCPD_REJECTED':
            expect(items).to_contain_text(observation[2])
        items.get_by_text('Compare a lab alternative', exact=True).click()
        assert items.locator('details pre').text_content() == texts[target]
        action = items.get_by_role('button', name='Check alternative offline')
        if not corrections:
            editor.evaluate("e=>e.value+=' '")
            action.click()
            expect(items).to_contain_text('The review changed')
            expect(items).not_to_contain_text('The original proposal is unchanged.')
            editor.evaluate('e=>e.value=e.value.slice(0,-1)')
        action.click()
        expect(items).to_contain_text('The original proposal is unchanged.')
        expect(editor).to_have_value(texts[name])
        expect(at('#vState')).to_have_text('Change blocked')
        expect(at('#vBack')).to_have_text('Blocked')
        expect(at('#vSend')).to_be_disabled()
        assert diagram.text_content() == review.locator('section').text_content()
        corrections += 1
    print(width, 'paired', len(results), 'alternative comparisons', corrections, flush=True)
    assert not errors, errors
    page.close()
    print(width, 'passed', len(texts), 'site maps, service boundaries and editor safety', flush=True)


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
