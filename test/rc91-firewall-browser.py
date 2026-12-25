"""Exercise listener AFM, staged comparisons and WAF without sending packets."""
from http.server import ThreadingHTTPServer
import os
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

matrix = run_path(str(Path(__file__).with_name('rc91-matrix-browser.py')))
Assets, replace_draft = matrix['Assets'], matrix['replace_draft']


def exercise(browser, origin, width):
    page = browser.new_page(viewport={'width': width, 'height': 850}, service_workers='block')
    page.set_default_timeout(8000)
    errors = []
    page.on('pageerror', lambda e: errors.append(str(e)))

    def local_only(route):
        req = route.request
        if req.method == 'GET' and req.url.startswith(origin) and '?' not in req.url:
            return route.continue_()
        errors.append('Unexpected network request')
        route.abort()

    # Corrupt one field on a real worker response to test evidence isolation.
    page.add_init_script("""window.Worker = class extends Worker {
        postMessage(message) {
            if (message.flow && window.badField) {
                const field=window.badField, deliver=this.onmessage;
                window.badField=null;
                this.onmessage = event => {
                    const flow=event.data.flow;
                    if(field==='port') flow.request.source_port++;
                    if(field==='traffic') flow.after.firewall.traffic_verified=true;
                    if(field==='pool') flow.after.pool='/Common/unexpected';
                    deliver(event);
                };
            }
            super.postMessage(message);
        }
    };""")
    page.route('**/*', local_only)
    page.goto(origin)
    at = page.locator
    config, editor, items = at('[data-v=vConfig]'), at('#vMerge'), at('#vItems')
    after, status, result = at('#vFlowAfter'), at('#vFlowStatus'), at('#vFlowResult')
    source, port = at('#vFlowSource'), at('#vFlowSourcePort')
    firewall, waf = after.locator('.flowFirewall'), after.locator('.flowWaf')
    enforced, staged = firewall.locator('.flowEnforced'), firewall.locator('.flowStaged')
    builder, group, choice = at('#vFirewallBuilder'), at('#vFirewallGroup'), at('#vFirewallCase')
    generate, preview = at('#vFirewallGenerate'), at('#vFirewallPreview')

    def open_trace(target='80', example=True):
        expect(at('#vReview')).to_be_visible()
        at('#vFlow > summary').click()
        expect(source).to_have_value('192.0.2.8' if example else '192.0.2.25')
        expect(port).to_have_value('')
        expect(at('#vFlowProtocol')).to_have_value('tcp')
        expect(at('#vFlowDestination')).to_have_value('198.51.100.98' if example else '198.51.100.91')
        expect(at('#vFlowPort')).to_have_value(target)
        expect(at('#vFlowHostname')).to_have_value('shop.example.invalid' if example else '')
        expect(at('#vFlowUri')).to_have_value('/shop/cart' if example else '')

    def load(name, cancel=False):
        config.click()
        family = name.split('-')[0]
        if family != group.input_value():
            group.select_option(family)
        choice.select_option(name)
        expect(items).to_be_empty()
        expected = preview.text_content()
        if cancel:
            previous = editor.input_value()
            replace_draft(page, generate, False)
            expect(editor).to_have_value(previous)
        replace_draft(page, generate, True)
        open_trace('443' if '.98:443' in expected else '80')
        expect(editor).to_have_value(expected)

    def snapshot():
        return (editor.input_value(), at('#vSaveUndo').is_disabled(),
                [at(k).text_content() for k in ('#vState', '#vTx', '#vBack', '#vRisk')])

    def trace(label):
        expect(result).to_be_empty()
        previous = snapshot()
        at('#vFlowRun').click()
        expect(after).to_contain_text(label)
        expect(firewall).to_contain_text('Live enforcement and traffic delivery remain unverified.')
        if label in ('Enforced rule specifies drop', 'Enforced rule specifies reject', 'Firewall decision unresolved'):
            expect(waf).to_have_count(0)
            expect(after).not_to_contain_text('/Common/fw91_pool')
            expect(after).not_to_contain_text('Configured members')
        expect(at('#vSend')).to_be_disabled()
        assert previous == snapshot()
        assert at('#vFlow').evaluate('e=>e.scrollWidth<=e.clientWidth+1'), width

    def corrupt(key):
        page.evaluate('key=>window.badField=key', key)
        at('#vFlowRun').click()
        expect(status).to_contain_text('Could not confirm')
        expect(result).to_be_empty()

    at('#vFormat').select_option('merge')
    at('#vFirewallBuilder > summary').click()
    expect(choice).to_have_value('enforced-standard')
    at('#vFirewallProfile').select_option('apm,ltm' if width == 320 else 'asm,ltm')
    expect(builder).to_contain_text('do not list AFM')
    builder.get_by_text('Preview firewall rules and service', exact=True).click()
    expected = page.evaluate("""async () => {
        const {firewallExamples}=await import('./rc91-firewall-examples.mjs');
        const {filterExamples}=await import('./rc91-filter-examples.mjs');
        return [...firewallExamples(),...filterExamples()].map(({id,text})=>[id,text]);
    }""")
    assert len(expected) == len(dict(expected)) == 168
    actual = builder.evaluate("""builder=>{
        const group=builder.querySelector('#vFirewallGroup'), choice=builder.querySelector('#vFirewallCase');
        const preview=builder.querySelector('#vFirewallPreview'), rows=[];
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
    assert len(actual) == 168 and dict(actual) == dict(expected)
    group.select_option('enforced')
    expect(choice).to_have_value('enforced-standard')
    assert builder.evaluate('e=>e.scrollWidth<=e.clientWidth+1'), width
    initial = preview.text_content()
    generate.click()
    open_trace()
    expect(editor).to_have_value(initial)
    expect(items).to_contain_text('Accepted by the lab VE')
    trace('Configured pool')
    expect(enforced).to_contain_text('Firewall policy · /Common/fw91_filter')
    expect(enforced).to_contain_text('Matched rule · clients · accept')
    expect(staged).to_have_count(0)
    expect(after).to_contain_text('Pool · /Common/fw91_pool')
    corrupt('traffic')
    source.fill('192.0.2.9')
    trace('Enforced rule specifies drop')
    expect(enforced).to_contain_text('Matched rule · otherwise · drop')
    corrupt('pool')
    load('enforced-reject', cancel=True)
    trace('Enforced rule specifies reject')
    load('enforced-no-fallback')
    source.fill('192.0.2.9')
    trace('Firewall decision unresolved')
    expect(enforced).to_contain_text('No matching firewall rule')
    for name in ('enforced-decisive', 'enforced-decisive-words', 'enforced-nested-both'):
        load(name)
        expect(items).to_contain_text('Syntax rejected')
        at('#vFlowRun').click()
        expect(status).to_have_text('Proposed path unavailable')
        expect(firewall).to_have_count(0)
        expect(after).not_to_contain_text('/Common/fw91_')
    load('enforced-decisive-ly')
    expect(items).to_contain_text('Accepted by the lab VE')
    trace('Configured pool')
    expect(enforced).to_contain_text('Matched rule · clients · accept-decisively')
    load('enforced-list')
    trace('Configured pool')
    expect(enforced).to_contain_text('Rule list · /Common/fw91_list')
    load('enforced-source-port')
    trace('Firewall decision unresolved')
    expect(enforced).to_contain_text('Firewall rule unresolved')
    port.fill('8080')
    trace('Configured pool')
    corrupt('port')
    port.fill('8081')
    trace('Enforced rule specifies drop')
    port.fill('65536')
    at('#vFlowRun').click()
    expect(status).to_contain_text('port')
    expect(result).to_be_empty()
    load('staged-standard')
    source.fill('192.0.2.9')
    trace('Configured pool')
    expect(enforced).to_have_count(0)
    expect(staged).to_contain_text('Staged AFM · comparison only')
    expect(staged).to_contain_text('Matched rule · otherwise · drop')
    load('enforced-dual-different')
    trace('Configured pool')
    expect(enforced).to_contain_text('Matched rule · clients · accept')
    expect(staged).to_contain_text('Matched rule · test · drop')
    load('waf-https')
    trace('Policy routing unresolved')
    expect(waf).to_contain_text('ASM policy · /Common/fw91_guard')
    expect(waf).to_contain_text('Candidate pool · /Common/fw91_pool')
    expect(waf).to_contain_text('No TLS handshake was tested.')
    source.fill('192.0.2.9')
    trace('Enforced rule specifies drop')
    load('enforced-missing-policy')
    expect(items).to_contain_text('Rejected by MCPD')
    rejected = editor.input_value()
    items.get_by_text('Compare a lab alternative', exact=True).click()
    expect(items.locator('details pre')).to_have_text(initial)
    items.get_by_role('button', name='Check alternative offline').click()
    expect(items).to_contain_text('The original proposal is unchanged.')
    expect(editor).to_have_value(rejected)
    expect(at('#vState')).to_have_text('Change blocked')
    expect(at('#vSaveUndo')).to_be_disabled()
    at('#vFlowRun').click()
    expect(status).to_have_text('Proposed path unavailable')
    expect(after).to_contain_text('The lab VE rejected this exact proposal')
    expect(firewall).to_have_count(0)
    expect(after).not_to_contain_text('/Common/fw91_')
    config.click()
    # A renamed rejection must lose the recorded lab result without gaining
    # a proposed path. The unsupported decisive rule now fails strict checks.
    renamed = dict(expected)['enforced-decisive'].replace('/Common/fw91_', '/Common/example_edge_')
    editor.fill(renamed)
    at('#vRun').click()
    open_trace(target='443', example=False)
    expect(at('#vTx')).to_have_text('FAIL')
    expect(at('#vBack')).to_have_text('Blocked')
    expect(at('#vSend')).to_be_disabled()
    source.fill('192.0.2.8')
    at('#vFlowDestination').fill('198.51.100.98')
    at('#vFlowPort').fill('80')
    at('#vFlowRun').click()
    expect(status).to_have_text('Proposed path unavailable')
    expect(at('#vFlowBefore')).to_be_visible()
    expect(after).to_contain_text('The merge failed. Correct the configuration before tracing the proposed path.')
    expect(after).not_to_contain_text('The lab VE rejected')
    expect(after).not_to_contain_text('/Common/example_edge_')
    expect(firewall).to_have_count(0)
    expect(result).not_to_contain_text('rollback path')
    config.click()
    # Keep names intact. A single source address edit still loses sample defaults.
    editor.fill(initial.replace('192.0.2.8 ', '192.0.2.18 '))
    expect(at('#vFlow')).to_have_count(0)
    at('#vRun').click()
    open_trace(target='443', example=False)
    expect(items).not_to_contain_text('Accepted by the lab VE')
    # Re-evaluate a real local file selection with an isolated policy edit.
    config.click()
    at('#vFile').set_input_files({'name': 'bigip.conf', 'mimeType': 'text/plain', 'buffer': initial.encode()})
    expect(at('#vBaseline')).to_contain_text('bigip.conf')
    policy = dict(expected)['enforced-drop']
    editor.fill(next(line for line in policy.splitlines() if line.startswith('security firewall policy ')) + '\n')
    at('#vRun').click()
    open_trace(target='443', example=False)
    source.fill('192.0.2.8')
    at('#vFlowDestination').fill('198.51.100.98')
    at('#vFlowPort').fill('80')
    trace('Enforced rule specifies drop')
    expect(at('#vFlowBefore .flowEnforced')).to_contain_text('Matched rule · clients · accept')
    expect(at('#vFlowBefore')).to_contain_text('Pool · /Common/fw91_pool')
    expect(enforced).to_contain_text('Matched rule · clients · drop')
    assert not errors, errors
    page.close()
    print(width, 'passed 168 firewall previews, AFM stages, source ports, WAF and paired rejection', flush=True)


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
