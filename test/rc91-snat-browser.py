"""Compare fixed SNAT declarations using local Chrome and offline WASM."""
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
    builder, group, choice = at('#vSnatBuilder'), at('#vSnatGroup'), at('#vSnatCase')
    generate, preview = at('#vSnatGenerate'), at('#vSnatPreview')
    profile = 'asm,ltm' if width == 1280 else 'apm,ltm'
    after, snat = at('#vFlowAfter'), at('#vFlowAfter .flowSnat')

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
            expect(choice).to_have_value(target if target in drafts else service + '-pool')
            if target not in drafts:
                expect(builder).to_contain_text('no matching translation example')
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
        expect(at('#vFlowDestination')).to_have_value('198.51.100.100' if example else '198.51.100.91')
        expect(at('#vFlowPort')).to_have_value('80' if example and '.100:80' in editor.input_value() else '443')
        expect(at('#vFlowHostname')).to_have_value('shop.example.invalid' if example else '')
        expect(at('#vFlowUri')).to_have_value('/shop' if example else '')

    def trace(mode=None):
        previous = snapshot()
        open_trace()
        at('#vFlowRun').click()
        expect(after).to_be_visible()
        if mode:
            expect(snat).to_be_visible()
            expect(snat).to_contain_text('Source address translation')
            expect(snat).to_contain_text(mode)
            expect(snat).to_contain_text('Live translation and return-path reachability are unknown.')
        else:
            expect(snat).to_have_count(0)
        assert previous == snapshot()
        expect(at('#vSend')).to_be_disabled()
        assert at('#vFlow').evaluate('e=>e.scrollWidth<=e.clientWidth+1'), width

    at('#vFormat').select_option('merge')
    at('#vSnatBuilder > summary').click()
    at('#vSnatProfile').select_option(profile)
    expect(choice).to_have_value('http-pool')
    builder.get_by_text('Preview translation and service configuration', exact=True).click()
    catalogs = page.evaluate("""async () => ({
        snat:(await import('./rc91-snat-examples.mjs')).snatExamples(),
        translations:(await import('./rc91-translations-examples.mjs')).translationsExamples()
    })""")
    drafts = {row['id']: row['text'] for rows in catalogs.values() for row in rows}
    assert len(drafts) == 148
    rendered = builder.evaluate("""el=>{
        const group=el.querySelector('#vSnatGroup'), choice=el.querySelector('#vSnatCase'), list=[];
        for(const scope of group.options){
            group.value=scope.value;
            group.dispatchEvent(new Event('change'));
            for(const option of choice.options){
                choice.value=option.value;
                choice.dispatchEvent(new Event('change'));
                list.push([choice.value, el.querySelector('#vSnatPreview').textContent]);
            }
        }
        return list;
    }""")
    assert len(rendered) == len(drafts) and dict(rendered) == drafts
    expect(builder).to_contain_text('Check provisioning')
    expect(builder).to_contain_text('cannot verify the live source address')
    assert builder.evaluate('e=>e.scrollWidth<=e.clientWidth+1'), width
    group.select_option('http')
    choice.select_option('http-pool')
    generate.click()
    expect(at('#vReview')).to_be_visible()
    expect(editor).to_have_value(drafts['http-pool'])

    accepted = set()
    for part, rows in catalogs.items():
        record = json.loads((HERE / f'rc91-ve-matrix-{part}.json').read_bytes())
        hashes = [hashlib.sha256(row['text'].encode()).hexdigest() for row in rows]
        assert hashlib.sha256(json.dumps(hashes, separators=(',', ':')).encode()).hexdigest() == record['inputs']
        assert record['validationOnly'] and record['unchanged'] and not record['rollbackVerified']
        left, right = record['reports']
        accepted.update(row['id'] for row, a, b in zip(rows, left, right, strict=True) if a == b == [0, 'ACCEPTED'])
    assert 'http-pool' in accepted
    expect(items).to_contain_text('Accepted by the lab VE')
    trace('Mode · SNAT pool')
    expect(snat).to_contain_text('Pool · /Common/snat91_egress')
    expect(snat).to_contain_text('Configured addresses · 2')
    select('http-automap')
    replace_draft(page, generate, False)
    expect(editor).to_have_value(drafts['http-pool'])
    at('#vRun').click()
    expect(at('#vPendingMerge')).to_be_visible()
    expect(at('#vReview')).to_be_hidden()
    replace_draft(page, generate, True)
    expect(at('#vReview')).to_be_visible()
    trace('Mode · Automap')
    for name in ('http-none', 'http-omitted'):
        load(name)
        trace('Mode · None on this listener')
    load('http-single')
    trace('Mode · SNAT pool')
    expect(snat).to_contain_text('Configured addresses · 1')
    def reversible_but_blocked(reason):
        expect(at('#vTx')).to_have_text('PASS')
        expect(at('#vState')).to_have_text('Change blocked')
        expect(at('#vRisk')).to_have_text('BLOCK')
        expect(items).to_contain_text(reason)
        expect(at('#vReverse')).to_contain_text('restored the modeled configuration')
        expect(at('#vScript')).to_contain_text('delete ltm snatpool /Common/snat91_egress')
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vDownloadConf')).to_be_disabled()
        expect(at('#vSend')).to_be_disabled()

    for case in ('http-pool-only', 'http-auto-pool', 'http-none-pool', 'http-duplicate', 'http-named-duplicate'):
        load(case)
        assert case in accepted
        expect(builder).to_contain_text('effective translation is ambiguous')
        reversible_but_blocked('The same translation occurs twice' if case.endswith('duplicate')
                               else 'without a translation type' if case == 'http-pool-only'
                               else 'mode conflicts with a pool reference')
        trace('Translation unresolved')
    for case in ('http-ipv6', 'http-mixed'):
        load(case)
        assert case in accepted
        if case == 'http-ipv6':
            reversible_but_blocked('The only translation is IPv6')
        trace('Mode · SNAT pool')
        expect(snat).to_contain_text('2001:db8:2::25')
        expect(after).to_contain_text('SNAT and listener address families differ')
    for case in ('http-named-disabled', 'http-named-v6'):
        load(case)
        assert case in accepted
        reversible_but_blocked('The only named translation is disabled' if case.endswith('disabled')
                               else 'The only translation is IPv6')
        trace('Translation unresolved')
        expect(snat).not_to_contain_text('Configured addresses')
    load('http-named-pair')
    assert 'http-named-pair' in accepted
    trace('Mode · SNAT pool')
    expect(snat).to_contain_text('Configured addresses · 2')
    expect(snat).to_contain_text('192.0.2.25')
    expect(snat).to_contain_text('192.0.2.26')
    for service in ('tcp', 'https', 'waf', 'access', 'combined'):
        name = service + '-pool'
        load(name)
        assert name in accepted
        if service == 'access':
            if profile == 'apm,ltm':
                reversible_but_blocked('ACCESS_PROFILE_REVIEW')
                expect(at('#vScript')).to_contain_text('delete apm profile access')
            else:
                expect(at('#vBack')).to_have_text('Blocked')
        trace('Mode · SNAT pool')
    for name, code, target in [
        ('http-missing', '0107163f', 'http-pool'),
        ('tcp-no-pool', '01071811', 'tcp-pool'),
        ('waf-domain', '01070710', 'waf-single'),
        ('combined-invalid', '01020059', 'combined-single'),
        ('http-named-shared', '0107176c', 'http-named'),
        ('https-named-negative', 'Input rejected', 'https-named-timeout'),
        ('http-named-invalid', 'Syntax rejected', 'http-named')
    ]:
        load(name)
        assert name not in accepted and target in accepted
        expect(items).to_contain_text(code)
        trace()
        expect(at('#vFlowStatus')).to_have_text('Proposed path unavailable')
        expect(after).to_contain_text('The lab VE rejected this exact proposal')
        items.get_by_text('Compare a lab alternative', exact=True).click()
        fixed = items.locator('details pre').text_content()
        assert fixed == drafts[target]
        button = items.get_by_role('button', name='Check alternative offline')
        if name == 'http-missing':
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
    # A translation edit loses both lab evidence and the sample request.
    edited = drafts['http-pool'].replace('192.0.2.25', '192.0.2.27')
    assert edited != drafts['http-pool']
    editor.fill(edited)
    expect(items).to_be_empty()
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    open_trace(example=False)
    expect(items).not_to_contain_text('Accepted by the lab VE')
    expect(items.get_by_text('Compare a lab alternative', exact=True)).to_have_count(0)
    assert not errors, errors
    page.close()
    print(width, 'passed', len(rendered), 'SNAT previews, trace limitations and editor safeguards', flush=True)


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
