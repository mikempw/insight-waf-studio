"""Check APM service dependencies, paired lab evidence and review holds."""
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
    group, case = at('#vAccessGroup'), at('#vAccessCase')
    builder, generate = at('#vAccessBuilder'), at('#vAccessGenerate')
    diagram, preview = at('#vAccessMap'), at('#vAccessPreview')
    review, trace = at('#vAccessReview'), at('#vFlowAfter .flowAccess')
    profile = 'asm,ltm' if width == 1280 else 'apm,ltm'
    at('#vFormat').select_option('merge')
    at('#vAccessBuilder > summary').click()
    expect(at('#vAccessProfile')).to_have_value('apm,ltm')
    at('#vAccessProfile').select_option(profile)
    expect(case).to_have_value('access-fix-classic')
    expect(diagram).to_contain_text('Attached access profile')
    expect(diagram).to_contain_text('Explicit log setting · default-log-setting')
    expect(diagram).to_contain_text('Default ending · path91_deny')
    builder.get_by_text('Preview configuration', exact=True).click()
    catalogs = page.evaluate("""async () => ({
        access:(await import('./rc91-access-examples.mjs')).accessExamples(),
        accessfix:(await import('./rc91-accessfix-examples.mjs')).accessfixExamples()
    })""")
    texts = {row['id']: row['text'] for rows in catalogs.values() for row in rows}
    rendered = builder.evaluate("""el=>{
        const group=el.querySelector('#vAccessGroup'), choice=el.querySelector('#vAccessCase'), list=[];
        for(const scope of group.options){
            group.value=scope.value;
            group.dispatchEvent(new Event('change'));
            for(const option of choice.options){
                choice.value=option.value;
                choice.dispatchEvent(new Event('change'));
                list.push([choice.value, el.querySelector('#vAccessPreview').textContent,
                    el.querySelector('#vAccessMap').innerText, el.scrollWidth<=el.clientWidth+1]);
            }
        }
        return list;
    }""")
    assert len(rendered) == len(texts) == 87
    labels = {'empty':'Empty policy', 'detached':'Unattached access profile',
              'missing-access':'Missing access profile', 'missing-policy':'Missing access policy',
              'missing-pool':'Backend pool missing', 'wrong-start':'Start · path91_absent',
              'wrong-ui':'Logout group · path91_absent', 'wrong-deny':'Fallback · path91_absent',
              'wrong-ending':'Default ending · path91_absent', 'wrong-agent':'Ending agent · path91_absent',
              'omit-deny':'outside the policy item list', 'missing-deny':'Ending item missing',
              'no-log':'No log setting', 'wrong-log':'Explicit log setting · path91_absent',
              'no-http':'lacks an HTTP profile', 'missing-guard':'Missing path91_guard',
              'missing-front':'Missing path91_front', 'missing-rule':'Missing iRule path91_rule'}
    for name, text, summary, fits in rendered:
        assert fits and text == texts[name], (name, width)
        service, key = name.split('-', 1)
        assert 'Authentication, session state and traffic delivery remain unverified' in summary
        assert ('ASM is absent' in summary) == (service == 'waf' and profile == 'apm,ltm')
        assert ('APM is absent' in summary) == (profile == 'asm,ltm')
        assert ('192.0.2.181:8443' in summary) == (key != 'missing-pool')
        assert ('default-log-setting' in summary) == ('/Common/default-log-setting' in text)
        assert ('Profile type · ltm-apm' in summary) == ('type ltm-apm ' in text)
        assert ('Default language · en' in summary) == ('default-language en' in text)
        assert ('Separate profile groups' in summary) == ('/Common/path91_logout ' in text)
        if key.startswith('fix-classic'):
            assert 'path91_ui (standard)' in summary
        if key in ('fix-default', 'fix-localized-default'):
            assert 'Logout group · none' in summary
        if key in labels:
            assert labels[key] in summary, (name, summary)
        if service == 'hook' and key != 'missing-rule':
            assert 'No rule was executed' in summary
        if service == 'waf' and key not in ('missing-guard','missing-front'):
            assert 'path91_front → ASM policy path91_guard' in summary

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
            target = service + '-' + variant
            expect(case).to_have_value(target if target in texts else service + '-fix-classic')
            if target not in texts:
                expect(builder).to_contain_text('No matching example')
        if case.input_value() != name:
            case.select_option(name)
        pending()
        assert preview.text_content() == texts[name]

    def modeled(name):
        service, key = name.split('-', 1)
        return (profile == 'apm,ltm' and service in ('access', 'hook')
                and key in ('empty', 'fix-classic', 'fix-classic-localized', 'fix-full', 'fix-default', 'fix-localized-default'))

    def shown(name):
        expect(at('#vReview')).to_be_visible()
        expect(review).to_be_visible()
        expect(editor).to_have_value(texts[name])
        expect(review).to_contain_text('Authentication, session state and traffic delivery remain unverified')
        assert diagram.text_content() == review.locator('section').text_content()
        assert review.evaluate('e=>e.scrollWidth<=e.clientWidth+1'), (width, name)
        expect(at('#vSend')).to_be_disabled()
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vDownloadConf')).to_be_disabled()
        expect(at('#vBack')).to_have_text('Verified' if modeled(name) else 'Blocked')
        if modeled(name):
            expect(at('#vTx')).to_have_text('PASS')
            expect(at('#vState')).to_have_text('Change blocked')
            expect(at('#vRisk')).to_have_text('BLOCK')
            if name.endswith('-empty'):
                expect(items).to_contain_text('ACCESS_PROFILE_REVIEW')
                expect(at('#vScript')).to_contain_text('delete apm profile access /Common/path91_access')
                expect(at('#vScript')).not_to_contain_text('delete apm policy policy-item')
            else:
                expect(items).to_contain_text('The only configured access ending is Deny')
                expect(at('#vScript')).to_contain_text('delete apm policy policy-item /Common/path91_start')
            if name.endswith('-default'):
                expect(at('#vScript')).not_to_contain_text('customization-group')

    def verify(name):
        select(name)
        replace_draft(page, generate, True)
        shown(name)

    def run_trace():
        before = at('#vBack').inner_text()
        at('#vFlow > summary').click()
        expect(at('#vFlowSource')).to_have_value('192.0.2.43')
        expect(at('#vFlowDestination')).to_have_value('198.51.100.181')
        expect(at('#vFlowPort')).to_have_value('443')
        at('#vFlowRun').click()
        expect(at('#vFlowAfter')).to_be_visible()
        expect(at('#vSend')).to_be_disabled()
        expect(at('#vBack')).to_have_text(before)
        assert at('#vFlow').evaluate('e=>e.scrollWidth<=e.clientWidth+1'), width

    select('access-fix-classic')
    generate.click()
    shown('access-fix-classic')
    select('hook-fix-classic')
    replace_draft(page, generate, False)
    pending()
    expect(editor).to_have_value(texts['access-fix-classic'])
    at('#vRun').click()
    expect(at('#vReview')).to_be_hidden()
    replace_draft(page, generate, True)
    shown('hook-fix-classic')
    run_trace()
    config.click()
    edited = texts['access-fix-classic'].replace('192.0.2.181', '192.0.2.120')
    editor.fill(edited)
    expect(items).to_be_empty()
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(review).to_have_count(0)
    expect(items).not_to_contain_text('Accepted by the lab VE')
    expect(items).not_to_contain_text('Rejected by MCPD')
    at('#vFlow > summary').click()
    expect(at('#vFlowDestination')).to_have_value('198.51.100.91')
    config.click()
    editor.fill(texts['access-fix-classic'])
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
        service, key = name.split('-', 1)
        verify(name)
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vSend')).to_be_disabled()
        if outcome == 'ACCEPTED':
            expect(items).to_contain_text('Accepted by the lab VE')
            if key in ('empty', 'detached', 'wrong-ui', 'fix-classic', 'fix-classic-localized',
                       'fix-full', 'fix-default', 'fix-localized-default'):
                run_trace()
                if key == 'detached':
                    expect(trace).to_have_count(0)
                    expect(at('#vFlowAfter')).to_contain_text('not attached to this listener')
                else:
                    expect(trace).to_contain_text('No branch was evaluated')
                    expect(trace).to_contain_text('Authentication, session state and traffic delivery remain unverified')
                    if service == 'hook' or key in ('fix-default','fix-localized-default','wrong-ui'):
                        expect(trace).to_contain_text('Access policy unresolved')
                        expect(trace).not_to_contain_text('Reachable endings')
                    elif key == 'empty':
                        expect(trace).to_contain_text('Empty access policy')
                        expect(trace).not_to_contain_text('Reachable endings')
                    else:
                        expect(trace).to_contain_text('Configured access branches')
                        expect(trace).to_contain_text('Reachable endings · DENY')
                        expect(trace).to_contain_text('Configured default · DENY')
                        expect(trace).to_contain_text('Start item · /Common/path91_start')
                        expect(trace).not_to_contain_text('ALLOW')
                        if service == 'waf':
                            expect(at('#vFlowAfter .flowWaf')).to_contain_text('WAF selection unresolved')
            if key == 'fix-classic' and not modeled(name):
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
        target = service + '-fix-classic'
        if outcome == 'MCPD_REJECTED':
            expect(items).to_contain_text(observation[2])
        if key in ('standard', 'wrong-start', 'missing-access', 'missing-policy'):
            run_trace()
            expect(trace).to_have_count(0)
            expect(at('#vFlowAfter')).to_contain_text('The lab VE rejected this exact proposal')
        assert results[target][1] == 'ACCEPTED'
        items.get_by_text('Compare a lab alternative', exact=True).click()
        expect(items).to_contain_text('Confirm the intended access policy')
        if key == 'standard':
            expect(items).to_contain_text('only the logout customization source')
            assert texts[name].replace('source modern', 'source standard') == texts[target]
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
    print(width, 'passed', len(texts), 'access maps, attachment boundaries and editor safety', flush=True)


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
