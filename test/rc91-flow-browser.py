"""Trace requests in the packaged merge editor without an appliance or API."""
from http.server import ThreadingHTTPServer
import os
from pathlib import Path
import re
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

Assets = run_path(str(Path(__file__).with_name('rc88-generator-browser.py')))['Assets']
POOL = 'ltm pool /Common/current { members { /Common/backend:8443 { address 192.0.2.11 } } }\n'
VIP = ('ltm virtual /Common/app { destination /Common/198.51.100.91:443 ip-protocol tcp '
       'pool /Common/current profiles { /Common/tcp { } } }\n')
BASELINE = '#TMSH-VERSION: 17.5.1.6\nltm node /Common/backend { address 192.0.2.11 }\n' + POOL + VIP


def exercise(browser, origin, width):
    page = browser.new_page(viewport={'width': width, 'height': 850}, service_workers='block')
    page.set_default_timeout(7000)
    errors = []
    page.on('pageerror', lambda e: errors.append(str(e)))

    def local_assets(route):
        req = route.request
        if req.method == 'GET' and req.url.startswith(origin) and re.fullmatch(
                r'(?:[\w.-]+\.(?:m?js|css)|favicon\.ico)?', req.url[len(origin):]):
            return route.continue_()
        errors.append('Unexpected ' + req.method + ' request')
        route.abort()

    # Replay real worker results, with optional deliberate corruption or delay.
    page.add_init_script("""window.Worker = class extends Worker {
        postMessage(message) {
            if (message.flow && window.inject) {
                const action = window.inject, done = this.onmessage;
                window.inject = '';
                this.onmessage = event => {
                    if (action === 'delay') {
                        window.releaseFlow = () => done(event);
                        document.documentElement.setAttribute('data-delayed','true');
                        return;
                    }
                    if (action === 'request') event.data.flow.request.port++;
                    else event.data.change_report.sha256[action]='0'.repeat(64);
                    done(event);
                };
            }
            super.postMessage(message);
        }
    };""")
    page.route('**/*', local_assets)
    page.goto(origin)
    at = page.locator
    config, editor = at('[data-v=vConfig]'), at('#vMerge')
    run, status, result = at('#vFlowRun'), at('#vFlowStatus'), at('#vFlowResult')
    before, after = at('#vFlowBefore'), at('#vFlowAfter')
    source, protocol, vlan = at('#vFlowSource'), at('#vFlowProtocol'), at('#vFlowVlan')

    def open_trace():
        expect(at('#vReview')).to_be_visible()
        at('#vFlow > summary').click()
        expect(run).to_be_visible()
        expect(at('#vFlow')).to_contain_text('No packets are sent')
        expect(source).to_have_value('192.0.2.25')
        expect(at('#vFlowDestination')).to_have_value('198.51.100.91')
        expect(at('#vFlowPort')).to_have_value('443')
        expect(protocol).to_have_value('tcp')
        expect(vlan).to_have_value('')

    def trace(expected):
        run.click()
        expect(run).to_be_enabled()
        expect(after).to_contain_text(expected)
        expect(at('#vSend')).to_be_disabled()
        assert at('#vFlow').evaluate('el => el.scrollWidth <= el.clientWidth + 1'), width

    def verdict():
        return [at('#'+n).inner_text() for n in ('vTx', 'vState', 'vBack', 'vRisk')] + [
            at('#vSaveUndo').is_disabled(), at('#vDownloadConf').is_disabled()]

    at('#vFormat').select_option('merge')
    at('#vSelectionBuilder > summary').click()
    expect(at('#vSelectionCase')).to_have_value('disjoint')
    at('#vSelectionGenerate').click()
    open_trace()
    original, current = editor.input_value(), verdict()
    at('#vSave').click()
    trace('/Common/steer91_a_vip')
    expect(before).to_contain_text('No matching virtual server')
    expect(after).to_contain_text('/Common/steer91_a_pool')
    expect(after).to_contain_text('192.0.2.81:8443')
    expect(result).to_contain_text('cannot establish full restoration')
    source.fill('192.0.2.210')
    expect(result).to_be_empty()
    trace('/Common/steer91_b_pool')
    expect(after).not_to_contain_text('/Common/steer91_a_pool')
    at('#vFlowHostname').fill('shop.example.invalid')
    at('#vFlowUri').fill('/checkout?marker=synthetic')
    trace('/Common/steer91_b_pool')
    expect(result).not_to_contain_text('marker')
    protocol.select_option('udp')
    expect(at('#vFlowUri')).to_be_disabled()
    expect(at('#vFlowHostname')).to_be_disabled()
    trace('No matching virtual server')
    expect(status).to_contain_text('review')
    protocol.select_option('tcp')
    at('#vFlowPort').fill('0')
    run.click()
    expect(status).to_contain_text('65535')
    expect(result).to_be_empty()
    at('#vFlowPort').fill('443')
    source.fill('192.0.2.25%2')
    run.click()
    expect(status).to_contain_text('same family and route domain')
    source.fill('2001:0db8:1::1%7')
    at('#vFlowDestination').fill('2001:db8:1::2%7')
    trace('No matching virtual server')
    source.fill('192.0.2.25')
    at('#vFlowDestination').fill('198.51.100.91')
    for change in ('request', 'baseline', 'proposal'):
        page.evaluate('arg=>window.inject=arg', change)
        run.click()
        expect(status).to_contain_text('Could not confirm')
        expect(result).to_be_empty()
    page.evaluate("window.inject='delay'")
    run.click()
    expect(at('html')).to_have_attribute('data-delayed', 'true')
    source.fill('192.0.2.210')
    page.evaluate('window.releaseFlow()')
    expect(run).to_be_enabled()
    expect(result).to_be_empty()
    expect(editor).to_have_value(original)
    assert verdict() == current
    at('#vSave').click()
    assert page.evaluate('downloads.length===2 && downloads[0].body===downloads[1].body')
    config.click()
    at('#vSelectionGroup').select_option('vlan')
    expect(at('#vFlow')).to_have_count(0)
    at('#vSelectionCase').select_option('vlan-+b-+g-same')
    page.once('dialog', lambda d: d.accept())
    at('#vSelectionGenerate').click()
    open_trace()
    trace('Listener selection is uncertain')
    expect(after).to_contain_text('Specify the ingress VLAN')
    for name, side in [('blue', 'a'), ('green', 'b')]:
        vlan.fill('/Common/steer91_' + name)
        trace('/Common/steer91_' + side + '_pool')

    # The ASM selection diagnostic can display a candidate. The actual
    # route and members must remain unresolved.
    config.click()
    at('#vStackBuilder > summary').click()
    page.once('dialog', lambda d: d.accept())
    at('#vStackGenerate').click()
    open_trace()
    trace('Policy routing unresolved')
    expect(after).to_contain_text('/Common/st91_service')
    expect(after.locator('.flowWaf')).to_contain_text('Candidate pool · /Common/st91_pool')
    expect(after.locator('.flowWaf')).to_contain_text('ASM policy · /Common/st91_guard')
    expect(after.locator(':scope > p').filter(has_text='/Common/st91_pool')).to_have_count(0)
    expect(after).not_to_contain_text('Pool · /Common/')
    expect(after).not_to_contain_text('Configured members')
    expect(status).to_contain_text('Path uncertain')
    # A silent edit also invalidates the binding before the next check.
    editor.evaluate("e=>{e.value += ' '}")
    run.click()
    expect(status).to_contain_text('The merge changed')
    expect(result).to_be_empty()

    # Import a real file through the normal local picker, replacing the lab profile.
    config.click()
    at('#vFile').set_input_files({'name': 'bigip.conf', 'mimeType': 'text/plain', 'buffer': BASELINE.encode()})
    expect(at('#vBaseline')).to_contain_text('bigip.conf')
    editor.fill((POOL + VIP).replace('/current', '/next'))
    at('#vRun').click()
    open_trace()
    trace('/Common/next')
    expect(before).to_contain_text('/Common/current')
    expect(status).to_contain_text('Modeled path changed')
    config.click()
    editor.fill(VIP.replace('/app', '/duplicate'))
    expect(at('#vFlow')).to_have_count(0)
    at('#vRun').click()
    open_trace()
    trace('The merge failed')
    expect(status).to_have_text('Proposed path unavailable')
    expect(before).to_contain_text('/Common/current')
    expect(after).not_to_contain_text('/Common/current')
    expect(at('#vState')).to_have_text('Change blocked')
    expect(at('#vSaveUndo')).to_be_disabled()
    assert not errors, errors
    page.close()
    print(width, 'passed offline merge request traces, binding and input isolation', flush=True)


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
