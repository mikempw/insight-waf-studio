"""Exercise HTTP policy routing with local WASM, never sending a request."""
from http.server import ThreadingHTTPServer
import os
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

matrix = run_path(str(Path(__file__).with_name('rc91-matrix-browser.py')))
Assets, replace_draft = matrix['Assets'], matrix['replace_draft']
MARKER = 'privateRoutingProbe'
BASE = (Path(__file__).resolve().parents[1] / 'offline/examples/flow.conf').read_text(
    encoding='utf-8').replace('policies none', 'policies { /Common/store-routes { } }')


def long_policy(skipped):
    def rule(i, condition):
        return (f'r{i} {{ ordinal {i} conditions {{ 0 {{ {condition} }} }} '
                'actions { 0 { forward select pool /Common/web } } }')

    rules = [rule(i+1, 'http-host host equals values { staff.example.invalid }') for i in range(skipped)]
    rules.append(rule(skipped+1, 'http-uri path starts-with values { /checkout } case-sensitive'))
    return ('ltm policy /Common/store-routes { controls { forwarding } requires { http } '
            'status published strategy /Common/first-match rules { ' + ' '.join(rules) + ' } }\n')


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

    page.route('**/*', local_only)
    page.goto(origin)
    at = page.locator
    config, editor = at('[data-v=vConfig]'), at('#vMerge')
    before, after = at('#vFlowBefore'), at('#vFlowAfter')
    uri, hostname = at('#vFlowUri'), at('#vFlowHostname')
    builder, pair = at('#vRoutingBuilder'), at('#vRoutingCase')
    generate = at('#vRoutingGenerate')

    def open_trace(example=True):
        expect(at('#vReview')).to_be_visible()
        at('#vFlow > summary').click()
        expect(uri).to_be_visible()
        expect(hostname).to_be_visible()
        expect(at('#vFlowProtocol')).to_have_value('tcp')
        expect(at('#vFlowDestination')).to_have_value('198.51.100.96' if example else '198.51.100.91')
        expect(at('#vFlowPort')).to_have_value('80' if example else '443')
        expect(hostname).to_have_value('shop.example.invalid' if example else '')
        expect(uri).to_have_value('/shop/cart' if example else '')

    def trace():
        expect(at('#vFlowResult')).to_be_empty()
        previous = at('#vState').text_content(), at('#vSaveUndo').is_disabled()
        at('#vFlowRun').click()
        expect(after).to_be_visible()
        expect(at('#vSend')).to_be_disabled()
        expect(at('#vItems')).not_to_contain_text(MARKER)
        assert previous == (at('#vState').text_content(), at('#vSaveUndo').is_disabled())
        assert at('#vFlow').evaluate('e=>e.scrollWidth<=e.clientWidth+1'), width

    at('#vFormat').select_option('merge')
    at('#vRoutingBuilder > summary').click()
    expect(pair).to_have_value('path-standard')
    indexed = page.evaluate("""async () => {
        const {default: data} = await import('./rc91-extended-data.mjs');
        return Object.hasOwn(data.receipts, 'routes');
    }""")
    at('#vRoutingProfile').select_option('apm,ltm' if width == 320 else 'asm,ltm')
    assert builder.evaluate('e=>e.scrollWidth<=e.clientWidth+1'), width
    generate.click()
    open_trace()
    initial = editor.input_value()
    if indexed:
        expect(at('#vItems')).to_contain_text('Accepted by the lab VE')
    trace()
    expect(after).to_contain_text('Matched · shop')
    expect(after).to_contain_text('URI path · prefix')
    expect(after).to_contain_text('Pool · /Common/route91_shop')
    uri.fill('/shop/cart?probe=' + MARKER)
    trace()
    expect(after).to_contain_text('Matched · shop')
    uri.fill('/other?probe=' + MARKER)
    trace()
    expect(after).to_contain_text('Skipped · shop')
    expect(after).to_contain_text('did not match')
    expect(after).to_contain_text('uses its default pool')
    expect(after).to_contain_text('Pool · /Common/route91_main')
    at('#vSave').click()
    assert page.evaluate('marker=>downloads.length===1 && !downloads[0].body.includes(marker)', MARKER)

    config.click()
    if indexed:
        # A reversible one-rule declaration cannot establish a runtime decision.
        for selected in ('path-best', 'path-all'):
            pair.select_option(selected)
            replace_draft(page, generate, True)
            open_trace()
            expect(at('#vItems')).to_contain_text('Accepted by the lab VE')
            expect(at('#vTx')).to_have_text('PASS')
            expect(at('#vSaveUndo')).to_be_enabled()
            trace()
            expect(after).to_contain_text('Policy routing unresolved')
            expect(after).not_to_contain_text('Pool · /Common/')
            config.click()
        # A lab acceptance says nothing about publication or which rule wins.
        pair.select_option('path-draft')
        replace_draft(page, generate, True)
        open_trace()
        expect(at('#vItems')).to_contain_text('Accepted by the lab VE')
        expect(at('#vTx')).to_have_text('PASS')
        expect(at('#vBack')).to_have_text('Verified')
        expect(at('#vState')).to_have_text('Change blocked')
        expect(at('#vRisk')).to_have_text('BLOCK')
        expect(at('#vItems')).to_contain_text('POLICY_DRAFT')
        expect(at('#vReverse')).to_contain_text('restored the modeled configuration')
        expect(at('#vScript')).to_contain_text('delete ltm policy /Common/route91_routes')
        expect(at('#vSaveUndo')).to_be_disabled()
        trace()
        expect(after).to_contain_text('Policy routing unresolved')
        expect(after.locator('.flowRules')).to_have_count(0)
        expect(after).not_to_contain_text('Pool · /Common/')
        expect(at('#vBack')).to_have_text('Verified')
        expect(at('#vRisk')).to_have_text('BLOCK')
        config.click()
        for selected, code in (
            ('fields-bad-path', 'POLICY_URI_HOST'),
            ('rule-duplicate-actions', 'POLICY_MULTIPLE_FORWARD'),
            ('rule-duplicate-action-id', 'POLICY_ACTION_INDEX'),
            ('rule-duplicate-condition-id', 'POLICY_CONDITION_INDEX')
        ):
            at('#vRoutingGroup').select_option(selected.split('-')[0])
            pair.select_option(selected)
            replace_draft(page, generate, True)
            open_trace()
            expect(at('#vItems')).to_contain_text('Accepted by the lab VE')
            expect(at('#vTx')).to_have_text('PASS')
            expect(at('#vBack')).to_have_text('Verified')
            expect(at('#vState')).to_have_text('Change blocked')
            expect(at('#vRisk')).to_have_text('BLOCK')
            expect(at('#vItems')).to_contain_text(code)
            expect(at('#vSaveUndo')).to_be_disabled()
            trace()
            expect(after).to_contain_text('Policy routing unresolved')
            expect(after).not_to_contain_text('Pool · /Common/')
            config.click()
        at('#vRoutingGroup').select_option('path')
        pair.select_option('path-no-http')
        replace_draft(page, generate, True)
        expect(at('#vReview')).to_be_visible()
        rejected = editor.input_value()
        expect(at('#vState')).to_have_text('Change blocked')
        expect(at('#vItems')).to_contain_text('Rejected by MCPD')
        expect(at('#vItems')).to_contain_text('010716d9')
        at('#vItems').get_by_text('Compare a lab alternative', exact=True).click()
        expect(at('#vItems details pre')).to_have_text(initial)
        at('#vItems').get_by_role('button', name='Check alternative offline').click()
        expect(at('#vItems')).to_contain_text('The original proposal is unchanged.')
        expect(editor).to_have_value(rejected)
        expect(at('#vState')).to_have_text('Change blocked')
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vSend')).to_be_disabled()
        config.click()
    previous = editor.input_value()
    at('#vRoutingGroup').select_option('order')
    pair.select_option('order-host-path')
    expect(at('#vItems')).to_be_empty()
    assert builder.evaluate('e=>e.scrollWidth<=e.clientWidth+1'), width
    replace_draft(page, generate, False)
    expect(editor).to_have_value(previous)
    replace_draft(page, generate, True)
    open_trace()
    trace()
    expect(after.locator('.flowRules li')).to_have_count(1)
    expect(after).to_contain_text('Matched · store')
    expect(after).not_to_contain_text('other (ordinal')
    hostname.fill('another.example.invalid')
    trace()
    checks = after.locator('.flowRules li')
    expect(checks).to_have_count(2)
    expect(checks.first).to_contain_text('Skipped · store')
    expect(checks.first).to_contain_text('HTTP hostname · exact match')
    expect(checks.last).to_contain_text('Matched · other')
    expect(after).to_contain_text('Pool · /Common/route91_main')
    hostname.fill('')
    trace()
    expect(after).to_contain_text('Policy routing unresolved')
    expect(after).not_to_contain_text('Pool · /Common/')
    expect(after).not_to_contain_text('default pool')

    config.click()
    pair.select_option('order-tie')
    replace_draft(page, generate, True)
    open_trace()
    if indexed:
        expect(at('#vItems')).to_contain_text('Accepted by the lab VE')
    trace()
    expect(after).to_contain_text('Policy routing unresolved')
    expect(after.locator('.flowRules')).to_have_count(0)
    expect(after).not_to_contain_text('Pool · /Common/')
    config.click()
    # The same query is significant when the policy compares the full URI.
    at('#vRoutingGroup').select_option('match')
    pair.select_option('match-uri-exact')
    replace_draft(page, generate, True)
    open_trace()
    trace()
    expect(after).to_contain_text('Matched · shop')
    uri.fill('/shop/cart?probe=' + MARKER)
    trace()
    expect(after).to_contain_text('Full URI · exact match')
    expect(after).to_contain_text('Skipped · shop')
    expect(after).to_contain_text('Pool · /Common/route91_main')
    config.click()
    # Only exact sample drafts may prefill the sample request.
    editor.fill(initial.replace('route91_', 'edited91_'))
    expect(at('#vFlow')).to_have_count(0)
    at('#vRun').click()
    open_trace(example=False)
    config.click()
    at('#vFile').set_input_files({'name': 'bigip.conf', 'mimeType': 'text/plain', 'buffer': BASE.encode()})
    expect(at('#vBaseline')).to_contain_text('bigip.conf')
    for skipped in (9, 65):
        editor.fill(long_policy(skipped))
        at('#vRun').click()
        open_trace(example=False)
        at('#vFlowDestination').fill('198.51.100.10')
        at('#vFlowPort').fill('80')
        hostname.fill('shop.example.invalid')
        uri.fill('/checkout/items?test=' + MARKER)
        trace()
        expect(before).to_contain_text('Matched · checkout')
        expect(before).to_contain_text('case-sensitive')
        expect(before).to_contain_text('Pool · /Common/payments')
        expect(after.locator('.flowRules li')).to_have_count(6)
        expect(after).to_contain_text('Pool · /Common/web')
        if skipped == 9:
            expect(after).to_contain_text('Matched · r10')
            expect(after).to_contain_text('Showing 6 of 10')
        else:
            expect(after).to_contain_text('Selected rule · r66')
            expect(after).to_contain_text('Later checks were omitted')
        config.click()
    assert not errors, errors
    page.close()
    print(width, 'passed HTTP first-match routes, before/after traces and query privacy, indexed', indexed, flush=True)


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
