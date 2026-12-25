"""Check ASM policy selection and candidate pools without issuing traffic."""
from http.server import ThreadingHTTPServer
from hashlib import sha256
import json
import os
import sys
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

matrix = run_path(str(Path(__file__).with_name('rc91-matrix-browser.py')))
Assets, replace_draft = matrix['Assets'], matrix['replace_draft']
MARKER = 'privateWafProbe'


def exercise(browser, origin, width):
    page = browser.new_page(viewport={'width': width, 'height': 850}, service_workers='block')
    page.set_default_timeout(8000)
    errors = []
    page.on('pageerror', lambda e: errors.append(str(e)))
    page.on('console', lambda m: errors.append('Request in console output') if MARKER in m.text else None)

    def local_only(route):
        req = route.request
        if req.method == 'GET' and req.url.startswith(origin) and '?' not in req.url:
            return route.continue_()
        errors.append('Unexpected network request')
        route.abort()

    # Simulate a contradictory verification flag on a genuine worker result.
    page.add_init_script("""window.Worker = class extends Worker {
        postMessage(message) {
            if (message.flow && window.badWafFlag) {
                window.badWafFlag = false;
                const deliver = this.onmessage;
                this.onmessage = event => {
                    event.data.flow.after.waf.enforcement_verified = true;
                    deliver(event);
                };
            }
            super.postMessage(message);
        }
    };""")
    page.route('**/*', local_only)
    page.goto(origin)
    at = page.locator
    config, editor = at('[data-v=vConfig]'), at('#vMerge')
    after, waf = at('#vFlowAfter'), at('#vFlowAfter .flowWaf')
    uri, hostname = at('#vFlowUri'), at('#vFlowHostname')
    builder, group, choice = at('#vWafBuilder'), at('#vWafGroup'), at('#vWafCase')
    generate, preview = at('#vWafGenerate'), at('#vWafPreview')
    profile = 'apm,ltm' if width == 320 else 'asm,ltm'

    def open_trace(port='80', example=True):
        expect(at('#vReview')).to_be_visible()
        at('#vFlow > summary').click()
        expect(uri).to_be_visible()
        expect(hostname).to_be_visible()
        expect(at('#vFlowProtocol')).to_have_value('tcp')
        expect(at('#vFlowDestination')).to_have_value('198.51.100.97' if example else '198.51.100.91')
        expect(at('#vFlowPort')).to_have_value(port)
        expect(hostname).to_have_value('shop.example.invalid' if example else '')
        expect(uri).to_have_value('/shop/cart' if example else '')

    def load(name):
        config.click()
        family = name.split('-')[0]
        if family != group.input_value():
            group.select_option(family)
        choice.select_option(name)
        expect(at('#vItems')).to_be_empty()
        expected = preview.text_content()
        replace_draft(page, generate, True)
        open_trace('443' if '.97:443' in expected else '80')
        expect(editor).to_have_value(expected)

    def snapshot():
        return editor.input_value(), at('#vSaveUndo').is_disabled(), [at(k).text_content() for k in ('#vState', '#vTx', '#vBack', '#vRisk')]

    def check_recovery():
        expect(at('#vTx')).to_have_text('PASS')
        expect(at('#vBack')).to_have_text('Verified')
        expect(at('#vItems')).to_contain_text('Accepted by the lab VE')
        expect(at('#vSend')).to_be_disabled()
        if profile == 'apm,ltm':
            expect(at('#vState')).to_have_text('Change blocked')
            expect(at('#vRisk')).to_have_text('BLOCK')
            expect(at('#vItems')).to_contain_text('ASM_PROVISIONING')
            expect(at('#vItems')).to_contain_text('A separate TMSH list check for ASM policies')
            expect(at('#vSaveUndo')).to_be_disabled()
            expect(at('#vDownloadConf')).to_be_disabled()
        else:
            expect(at('#vItems')).not_to_contain_text('ASM_PROVISIONING')
            expect(at('#vSaveUndo')).to_be_enabled()
            expect(at('#vDownloadConf')).to_be_enabled()

    def trace(label, pool=None, imported=False, detached=False):
        expect(at('#vFlowResult')).to_be_empty()
        previous = snapshot()
        at('#vFlowRun').click()
        expect(after).to_contain_text('Configured pool' if detached else 'Policy routing unresolved')
        expect(waf).to_contain_text(label)
        expect(waf).to_contain_text('No WAF enforcement, HTTP allow or block decision, or traffic delivery was verified.')
        if detached:
            expect(after).to_contain_text('Pool · /Common/waf91_' + pool)
            expect(waf).not_to_contain_text('LTM policy')
        else:
            expect(after).not_to_contain_text('Pool · /Common/')
        if pool:
            expect(waf).to_contain_text('Candidate pool · /Common/waf91_' + pool)
        else:
            expect(waf).not_to_contain_text('Candidate pool')
        if label != 'WAF policy selected':
            expect(waf).not_to_contain_text('ASM policy ·')
            expect(waf).not_to_contain_text('Configured blocking mode')
        expect(at('#vFlowBefore .flowWaf')).to_have_count(1 if imported else 0)
        expect(at('#vItems')).not_to_contain_text(MARKER)
        expect(at('#vSend')).to_be_disabled()
        assert previous == snapshot()
        assert at('#vFlow').evaluate('e=>e.scrollWidth<=e.clientWidth+1'), width

    # The fixture opens the verifier on load. Installed Studio opens at home.
    if not at('#verifyDialog').is_visible():
        at('#openVerify').click()
    expect(at('#verifyDialog')).to_be_visible()
    at('#vFormat').select_option('merge')
    at('#vWafBuilder > summary').click()
    expect(choice).to_have_value('combined-default-enable')
    at('#vWafProfile').select_option('apm,ltm')
    expect(builder).to_contain_text('APM + LTM omits ASM')
    expect(builder).to_contain_text('deployment stays blocked')
    apm_preview = preview.text_content()
    at('#vWafProfile').select_option('asm,ltm')
    expect(builder).not_to_contain_text('APM + LTM omits ASM')
    assert preview.text_content() == apm_preview
    at('#vWafProfile').select_option(profile)
    builder.get_by_text('Preview policies, pools and virtual server', exact=True).click()
    # Read every fixed preview from the rendered selector, independently of receipts.
    expected = page.evaluate("""async () => {
        const {wafExamples}=await import('./rc91-waf-examples.mjs');
        const {guardExamples}=await import('./rc91-guard-examples.mjs');
        return [...wafExamples(),...guardExamples()].map(({id,text})=>[id,text]);
    }""")
    assert len(expected) == len(dict(expected)) == 180
    actual = builder.evaluate("""builder=>{
        const group=builder.querySelector('#vWafGroup'), choice=builder.querySelector('#vWafCase');
        const preview=builder.querySelector('#vWafPreview'), rows=[];
        for(const layout of group.options){
            group.value=layout.value;
            group.dispatchEvent(new Event('change'));
            for(const option of choice.options){
                choice.value=option.value;
                choice.dispatchEvent(new Event('change'));
                rows.push([choice.value,preview.textContent]);
            }
        }
        return rows;
    }""")
    assert len(actual) == 180 and dict(actual) == dict(expected)
    group.select_option('combined')
    expect(choice).to_have_value('combined-default-enable')
    assert builder.evaluate('e=>e.scrollWidth<=e.clientWidth+1'), width
    initial = preview.text_content()
    generate.click()
    open_trace()
    expect(editor).to_have_value(initial)
    check_recovery()
    trace('WAF policy selected', 'shop')
    expect(waf).to_contain_text('LTM policy · /Common/waf91_front · rule protect')
    expect(waf).to_contain_text('ASM policy · /Common/waf91_guard')
    expect(waf).to_contain_text('Configured blocking mode · enabled')
    page.evaluate('window.badWafFlag=true')
    uri.fill('/shop/cart?key=' + MARKER)
    trace('WAF selection unresolved')
    uri.fill('/other?key=' + MARKER)
    trace('WAF policy selected', 'main')
    expect(waf).to_contain_text('rule other')
    if page.evaluate('Array.isArray(window.downloads)'):
        at('#vSave').click()
        assert page.evaluate('downloads.length===1')
        exported = page.evaluate('downloads[0]')
    else:
        with page.expect_download() as pending:
            at('#vSave').click()
        download = pending.value
        assert download.failure() is None
        exported = {'name': download.suggested_filename, 'body': download.path().read_text(encoding='utf-8')}
        download.delete()
    assert MARKER not in exported['body']
    assert exported['name'] == 'change-review.json'
    review = json.loads(exported['body'])
    tx, evidence = review['tx'], review['recordedMerge']
    report, comparison = tx['change_report'], evidence['comparison']
    assert review['sendable'] is False and review['device'] is None
    assert tx['native_verified'] is False and tx['status'] == 'PASS'
    assert tx['rollback_gate']['verified'] and tx['generated_rollback']['matches_baseline']
    assert evidence['match'] and not evidence['eligible'] and evidence['record']['modules'] == profile
    assert evidence['record']['proposalSha256'] == report['sha256']['proposal'] == sha256(initial.encode()).hexdigest()
    assert evidence['record']['baselineSha256'] == report['sha256']['baseline']
    assert comparison['decision'] == 'ACCEPTED' and comparison['rollbackVerified']
    assert comparison['risk'] == report['decision']
    assert evidence['blocked'] == comparison['blocked'] == (profile == 'apm,ltm')
    assert comparison['reason'] == ('RISK_BLOCK' if profile == 'apm,ltm' else 'RECORDED_ACCEPTANCE')
    holds = [(f['code'], f['points']) for f in report['factors'] if f['points'] >= 80]
    assert holds == ([('ASM_PROVISIONING', 80)] if profile == 'apm,ltm' else [])
    config.click()
    choice.select_option('combined-except-shop')
    replace_draft(page, generate, False)
    expect(editor).to_have_value(initial)
    replace_draft(page, generate, True)
    open_trace()
    trace('Rule disables WAF', 'shop')
    expect(waf).to_contain_text('rule protect')
    config.click()
    choice.select_option('combined-standard')
    expect(builder).to_contain_text('No fallback')
    rejected = preview.text_content()
    replace_draft(page, generate, True)
    expect(at('#vReview')).to_be_visible()
    expect(at('#vState')).to_have_text('Change blocked')
    expect(at('#vItems')).to_contain_text('Rejected by MCPD')
    expect(at('#vItems')).to_contain_text('0107172c')
    at('#vItems').get_by_text('Compare a lab alternative', exact=True).click()
    expect(at('#vItems details pre')).to_have_text(initial)
    at('#vItems').get_by_role('button', name='Check alternative offline').click()
    expect(at('#vItems')).to_contain_text('The original proposal is unchanged.')
    if profile == 'apm,ltm':
        alternative = at('#vItems details').filter(has_text='Compare a lab alternative')
        expect(alternative).to_contain_text('Deployment remains blocked')
        expect(alternative).to_contain_text('Confirm ASM provisioning')
    expect(editor).to_have_value(rejected)
    expect(at('#vState')).to_have_text('Change blocked')
    expect(at('#vSaveUndo')).to_be_disabled()
    expect(at('#vSend')).to_be_disabled()
    # A successful alternative never alters the rejected draft's trace.
    open_trace()
    at('#vFlowRun').click()
    expect(at('#vFlowBefore')).to_be_visible()
    expect(at('#vFlowStatus')).to_have_text('Proposed path unavailable')
    expect(after).to_contain_text('The lab VE rejected this exact proposal')
    expect(waf).to_have_count(0)
    expect(after).not_to_contain_text('/Common/waf91_')
    expect(at('#vFlowResult')).not_to_contain_text('rollback path')
    expect(editor).to_have_value(rejected)
    load('global-transparent')
    trace('WAF policy selected', 'main')
    expect(waf).to_contain_text('Configured blocking mode · disabled')
    for selected in ('combined-guard-gap', 'combined-guard-pool-and-waf', 'combined-guard-by-host'):
        load(selected)
        check_recovery()
        trace('WAF policy selected', 'shop')
    load('combined-guard-https')
    expect(at('#vItems')).to_contain_text('Accepted by the lab VE')
    trace('WAF policy selected', 'shop')
    expect(waf).to_contain_text('No TLS handshake was tested.')
    load('global-inactive')
    trace('WAF selection unresolved')
    load('global-unattached')
    trace('No matching WAF action', 'main', detached=True)
    load('global-draft')
    expect(at('#vItems')).to_contain_text('Accepted by the lab VE')
    expect(at('#vTx')).to_have_text('REVIEW' if width == 320 else 'PASS')
    expect(at('#vState')).to_have_text('Change blocked')
    if width != 320:
        expect(at('#vReverse')).to_contain_text('restored the modeled configuration')
        expect(at('#vItems')).to_contain_text('POLICY_DRAFT')
    expect(at('#vSaveUndo')).to_be_disabled()
    trace('WAF selection unresolved')
    load('combined-guard-conflicting-actions')
    expect(at('#vItems')).to_contain_text('Accepted by the lab VE')
    expect(at('#vState')).to_have_text('Change blocked')
    expect(at('#vTx')).to_have_text('REVIEW' if width == 320 else 'PASS')
    expect(at('#vSaveUndo')).to_be_disabled()
    if width != 320:
        expect(at('#vItems')).to_contain_text('WAF_CONFLICT')
    trace('WAF selection unresolved')
    load('separate-default-disable')
    trace('WAF policy selected', 'shop')
    uri.fill('/other')
    trace('Rule disables WAF', 'main')
    load('conditional-default-enable')
    trace('WAF policy selected', 'main')
    load('global-standard')
    uri.fill('/other')
    trace('WAF policy selected', 'main')
    config.click()
    # Custom changes must lose example defaults and any exact receipt.
    assert '/shop ' in initial
    editor.fill(initial.replace('/shop ', '/edited '))
    expect(at('#vFlow')).to_have_count(0)
    at('#vRun').click()
    open_trace(port='443', example=False)
    expect(at('#vItems')).not_to_contain_text('Accepted by the lab VE')
    # Compare an imported service with a single ASM edit. The candidate does
    # not change even though the blocking-mode setting does.
    config.click()
    at('#vFile').set_input_files({'name': 'bigip.conf', 'mimeType': 'text/plain', 'buffer': initial.encode()})
    expect(at('#vBaseline')).to_contain_text('bigip.conf')
    transparent = dict(expected)['combined-transparent']
    editor.fill(next(row for row in transparent.splitlines() if row.startswith('asm policy ')) + '\n')
    at('#vRun').click()
    open_trace(port='443', example=False)
    at('#vFlowDestination').fill('198.51.100.97')
    at('#vFlowPort').fill('80')
    hostname.fill('shop.example.invalid')
    uri.fill('/shop/cart')
    trace('WAF policy selected', 'shop', imported=True)
    before_waf = at('#vFlowBefore .flowWaf')
    expect(before_waf).to_contain_text('Candidate pool · /Common/waf91_shop')
    expect(before_waf).to_contain_text('Configured blocking mode · enabled')
    expect(waf).to_contain_text('Configured blocking mode · disabled')
    assert not errors, errors
    page.close()
    print(width, 'passed 180 WAF previews, policy selection, candidate pools and privacy and paired evidence', flush=True)


if __name__ == '__main__':
    if sys.argv[1:] == ['--installed']:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(executable_path=os.environ['BROWSER'])
            for site, size in [('http://127.0.0.1:8081/', 320), ('http://localhost:8080/', 1280)]:
                exercise(browser, site, size)
            browser.close()
        sys.exit(0)
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as pw:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            browser = pw.chromium.launch(executable_path=os.environ['BROWSER'])
            for size in (320, 1280):
                exercise(browser, f'http://127.0.0.1:{server.server_port}/', size)
            browser.close()
        finally:
            server.shutdown()
