"""Compare fixed persistence declarations using local Chrome and offline WASM."""
from http.server import ThreadingHTTPServer
import hashlib
import json
import os
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

HERE = Path(__file__).resolve().parent
matrix = run_path(str(HERE / 'rc91-matrix-browser.py'))
Assets, replace_draft = matrix['Assets'], matrix['replace_draft']


def exercise(browser, origin, width):
    page = browser.new_page(viewport={'width': width, 'height': 850}, service_workers='block')
    page.set_default_timeout(8000)
    errors = []
    page.on('pageerror', lambda e: errors.append(str(e)))

    def local_only(route):
        request = route.request
        if request.method == 'GET' and request.url.startswith(origin) and '?' not in request.url:
            return route.continue_()
        errors.append('Unexpected network request')
        route.abort()

    page.route('**/*', local_only)
    page.goto(origin)
    at = page.locator
    config, editor, items = at('[data-v=vConfig]'), at('#vMerge'), at('#vItems')
    builder, group, choice = at('#vPersistenceBuilder'), at('#vPersistenceGroup'), at('#vPersistenceCase')
    generate, preview = at('#vPersistenceGenerate'), at('#vPersistencePreview')
    profile = 'asm,ltm' if width == 1280 else 'apm,ltm'
    after, persistence = at('#vFlowAfter'), at('#vFlowAfter .flowPersistence')

    def snapshot():
        return (editor.input_value(), at('#vSaveUndo').is_disabled(), at('#vDownloadConf').is_disabled(),
                [at(k).text_content() for k in ('#vState', '#vTx', '#vBack', '#vRisk')])

    def select(name):
        config.click()
        service = name.split('-')[0]
        if service != group.input_value():
            suffix = choice.input_value().split('-', 1)[1]
            group.select_option(service)
            target = service + '-' + suffix
            expect(choice).to_have_value(target if target in drafts else service + '-plain')
            if target not in drafts:
                expect(builder).to_contain_text('no matching derived example')
        if choice.input_value() != name:
            choice.select_option(name)
        expect(items).to_be_empty()
        expect(at('#vPendingMerge')).to_be_visible()
        expect(at('#vFlow')).to_have_count(0)
        assert preview.text_content() == drafts[name]

    def load(name):
        select(name)
        replace_draft(page, generate, True)
        expect(at('#vReview')).to_be_visible()
        expect(editor).to_have_value(drafts[name])
        expect(at('#vSend')).to_be_disabled()
        if name in accepted:
            expect(items).to_contain_text('Accepted by the lab VE')
        else:
            expect(at('#vState')).to_have_text('Change blocked')
            expect(at('#vSaveUndo')).to_be_disabled()
            expect(at('#vDownloadConf')).to_be_disabled()

    def open_trace(example=True):
        at('#vFlow > summary').click()
        expect(at('#vFlowSource')).to_have_value('192.0.2.17' if example else '192.0.2.25')
        expect(at('#vFlowDestination')).to_have_value('198.51.100.99' if example else '198.51.100.91')
        expect(at('#vFlowPort')).to_have_value('80' if example and '.99:80' in editor.input_value() else '443')
        expect(at('#vFlowHostname')).to_have_value('shop.example.invalid' if example else '')
        expect(at('#vFlowUri')).to_have_value('/shop' if example else '')

    def trace(profile=None):
        previous = snapshot()
        open_trace()
        at('#vFlowRun').click()
        expect(after).to_be_visible()
        if profile:
            expect(persistence).to_contain_text('Persistence attachments')
            expect(persistence).to_contain_text('Explicit default · /Common/' + profile)
            expect(persistence).to_contain_text('Persistence records and member selection are unknown.')
        else:
            expect(persistence).to_have_count(0)
        assert previous == snapshot()
        expect(at('#vSend')).to_be_disabled()
        assert at('#vFlow').evaluate('e=>e.scrollWidth<=e.clientWidth+1'), width

    at('#vFormat').select_option('merge')
    at('#vPersistenceBuilder > summary').click()
    at('#vPersistenceProfile').select_option(profile)
    expect(choice).to_have_value('http-cookie')
    builder.get_by_text('Preview profiles, pool and virtual server', exact=True).click()
    catalogs = page.evaluate("""async () => ({
        persistence:(await import('./rc91-persistence-examples.mjs')).persistenceExamples(),
        derived:(await import('./rc91-derived-examples.mjs')).derivedExamples()
    })""")
    drafts = {row['id']: row['text'] for rows in catalogs.values() for row in rows}
    assert len(drafts) == 144
    rendered = builder.evaluate("""el=>{
        const group=el.querySelector('#vPersistenceGroup'), choice=el.querySelector('#vPersistenceCase'), list=[];
        for(const scope of group.options){
            group.value=scope.value;
            group.dispatchEvent(new Event('change'));
            for(const option of choice.options){
                choice.value=option.value;
                choice.dispatchEvent(new Event('change'));
                list.push([choice.value, el.querySelector('#vPersistencePreview').textContent]);
            }
        }
        return list;
    }""")
    assert len(rendered) == len(drafts) and dict(rendered) == drafts
    expect(builder).to_contain_text('Check provisioning')
    expect(builder).to_contain_text('cannot verify whether a returning client reaches the same pool member')
    assert builder.evaluate('e=>e.scrollWidth<=e.clientWidth+1'), width
    group.select_option('http')
    choice.select_option('http-cookie')
    generate.click()
    expect(at('#vReview')).to_be_visible()
    expect(editor).to_have_value(drafts['http-cookie'])

    # Compare expected outcomes against the frozen receipt, independent of
    # the browser's own lookup.
    accepted = set()
    for part, rows in catalogs.items():
        record = json.loads((HERE / f'rc91-ve-matrix-{part}.json').read_bytes())
        hashes = [hashlib.sha256(row['text'].encode()).hexdigest() for row in rows]
        assert hashlib.sha256(json.dumps(hashes, separators=(',', ':')).encode()).hexdigest() == record['inputs']
        assert record['validationOnly'] and record['unchanged'] and not record['rollbackVerified']
        left, right = record['reports']
        accepted.update(row['id'] for row, a, b in zip(rows, left, right, strict=True) if a == b == [0, 'ACCEPTED'])
    assert 'http-cookie' in accepted
    expect(items).to_contain_text('Accepted by the lab VE')
    trace('cookie')
    expect(persistence).to_contain_text('Fallback · none listed')
    select('http-fallback')
    replace_draft(page, generate, False)
    expect(editor).to_have_value(drafts['http-cookie'])
    at('#vRun').click()
    expect(at('#vPendingMerge')).to_be_visible()
    expect(at('#vReview')).to_be_hidden()
    replace_draft(page, generate, True)
    expect(at('#vReview')).to_be_visible()
    trace('cookie')
    expect(persistence).to_contain_text('Fallback · /Common/source_addr')
    load('http-plain')
    trace()
    load('tcp-source')
    trace('source_addr')
    load('http-custom-cookie')
    assert 'http-custom-cookie' in accepted
    open_trace()
    at('#vFlowRun').click()
    expect(persistence).to_contain_text('Persistence settings unresolved')
    load('https-cookie')
    trace('cookie')
    expect(persistence).to_contain_text('Cookie handling assumes successful TLS termination')
    for name in ('http-same-name', 'tcp-same-name', 'http-duplicate', 'https-implicit', 'waf-duplicate',
                 'access-implicit', 'access-duplicate'):
        load(name)
        assert name in accepted
        if not name.endswith('-implicit'):
            expect(builder).to_contain_text('Profile selection is ambiguous')
        if name.startswith('access-'):
            expect(items).to_contain_text('access policy is empty' if profile == 'apm,ltm' else 'ACCESS_PROFILE_REVIEW')
            expect(at('#vRisk')).to_have_text('BLOCK')
            expect(at('#vBack')).to_have_text('Verified' if profile == 'apm,ltm' else 'Blocked')
        if name.startswith('waf-' if profile == 'apm,ltm' else 'access-'):
            expect(at('#vTx')).to_have_text('REVIEW')
        else:
            expect(at('#vTx')).to_have_text('PASS')
            expect(at('#vRisk')).to_have_text('BLOCK')
            expect(at('#vState')).to_have_text('Change blocked')
            expect(at('#vReverse')).to_contain_text('restored the modeled configuration')
            expect(at('#vScript')).to_contain_text('delete ltm virtual /Common/stick91_service')
            if name.endswith('-same-name'):
                expect(items).to_contain_text('The active persistence binding is unresolved')
                script = at('#vScript').inner_text().splitlines()
                for kind in ('cookie', 'source-addr'):
                    assert script.index(f'delete ltm persistence {kind} /Common/stick91_session') > script.index('delete ltm virtual /Common/stick91_service')
            else:
                expect(at('#vScript')).not_to_contain_text('delete ltm persistence')
                expect(items).to_contain_text('Select one explicit default' if name.endswith('-implicit') else 'Keep one cookie attachment')
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vDownloadConf')).to_be_disabled()
        open_trace()
        at('#vFlowRun').click()
        expect(persistence).to_contain_text('No unambiguous explicit default' if name.endswith('-implicit') else 'Persistence settings unresolved')
        expect(persistence).not_to_contain_text('Explicit default')
    for service in ('waf', 'access', 'combined'):
        name = service + '-cookie'
        load(name)
        assert name in accepted
        if service == 'access':
            expect(at('#vState')).to_have_text('Change blocked')
            expect(at('#vSaveUndo')).to_be_disabled()
            expect(at('#vDownloadConf')).to_be_disabled()
            expect(at('#vBack')).to_have_text('Verified' if profile == 'apm,ltm' else 'Blocked')
            expect(items).to_contain_text('ACCESS_PROFILE_REVIEW')
        trace('cookie')
    for name, code, correction in [
        ('http-reverse', '01070397', 'http-source'),
        ('http-only-source', '01070396', 'http-source'),
        ('tcp-cookie', '01070309', 'tcp-source'),
        ('http-missing-parent', '01070591', 'http-custom-cookie')
    ]:
        load(name)
        assert name not in accepted and correction in accepted
        expect(items).to_contain_text(code)
        trace()
        expect(at('#vFlowStatus')).to_have_text('Proposed path unavailable')
        expect(after).to_contain_text('The lab VE rejected this exact proposal')
        items.get_by_text('Compare a lab alternative', exact=True).click()
        fixed = items.locator('details pre').text_content()
        assert fixed == drafts[correction]
        button = items.get_by_role('button', name='Check alternative offline')
        if name == 'http-reverse':
            # A silent edit must invalidate the comparison before a retry.
            editor.evaluate("e=>e.value+=' '")
            button.click()
            expect(items).to_contain_text('The review changed')
            expect(items).not_to_contain_text('The original proposal is unchanged.')
            editor.evaluate('e=>e.value=e.value.slice(0,-1)')
        previous = snapshot()
        button.click()
        expect(items).to_contain_text('The original proposal is unchanged.')
        assert previous == snapshot()
        expect(at('#vSend')).to_be_disabled()
    config.click()
    # Editing a single address invalidates the receipt and example defaults.
    edited = drafts['http-cookie'].replace('192.0.2.81', '192.0.2.83')
    editor.fill(edited)
    expect(items).to_be_empty()
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    open_trace(example=False)
    expect(items).not_to_contain_text('Accepted by the lab VE')
    expect(items.get_by_text('Compare a lab alternative', exact=True)).to_have_count(0)
    assert not errors, errors
    page.close()
    print(width, 'passed 144 persistence previews, default and fallback checks and draft safeguards', flush=True)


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
