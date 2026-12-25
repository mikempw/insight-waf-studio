"""Check modeled priority groups and availability labels without any backend."""
from http.server import ThreadingHTTPServer
import os
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

Assets = run_path(str(Path(__file__).with_name('rc88-generator-browser.py')))['Assets']


def pool(minimum, extra=''):
    return (
        f'ltm pool /Common/origin {{ min-active-members {minimum} members {{ '
        '/Common/a:8443 { address 192.0.2.81 priority-group 10 } '
        '/Common/b:8443 { address 192.0.2.82 priority-group 5 } '
        '/Common/c:8443 { address 192.0.2.83 priority-group 20 session user-disabled } '
        '} ' + extra + ' }\n'
    )


BASELINE = (
    '#TMSH-VERSION: 17.5.1.6\n'
    'ltm node /Common/a { address 192.0.2.81 }\n'
    'ltm node /Common/b { address 192.0.2.82 }\n'
    'ltm node /Common/c { address 192.0.2.83 }\n'
) + pool(1) + (
    'ltm virtual /Common/shop { destination /Common/198.51.100.91:443 ip-protocol tcp '
    'pool /Common/origin profiles { /Common/tcp { } } }\n'
)


def exercise(browser, origin, width):
    page = browser.new_page(viewport={'width': width, 'height': 850}, service_workers='block')
    page.set_default_timeout(7000)
    errors = []
    page.on('pageerror', lambda e: errors.append(str(e)))

    def local_only(route):
        req = route.request
        if req.method == 'GET' and req.url.startswith(origin):
            return route.continue_()
        errors.append('Unexpected network request')
        route.abort()

    # An inconsistent diagnostic must never produce a positive eligibility label.
    page.add_init_script("""window.Worker = class extends Worker {
        postMessage(message) {
            if (message.flow && window.corruptPriority) {
                window.corruptPriority = false;
                const done = this.onmessage;
                this.onmessage = event => {
                    event.data.flow.after.priority.active_count++;
                    done(event);
                };
            }
            super.postMessage(message);
        }
    };""")
    page.route('**/*', local_only)
    page.goto(origin)
    at = page.locator
    if not at('#verifyDialog').is_visible():
        at('#openVerify').click()
    config, editor = at('[data-v=vConfig]'), at('#vMerge')
    before, after = at('#vFlowBefore'), at('#vFlowAfter')

    def open_trace():
        expect(at('#vReview')).to_be_visible()
        at('#vFlow > summary').click()
        expect(at('#vFlowRun')).to_be_visible()
        expect(at('#vFlow')).to_contain_text('cannot verify live health')

    def verdict():
        return [at('#'+n).inner_text() for n in ('vTx', 'vState', 'vBack', 'vRisk')] + [
            at('#vSaveUndo').is_disabled(), at('#vDownloadConf').is_disabled()]

    def trace():
        prior = verdict()
        at('#vFlowRun').click()
        expect(at('#vFlowRun')).to_be_enabled()
        expect(after).to_be_visible()
        expect(at('#vSend')).to_be_disabled()
        assert verdict() == prior
        assert at('#vFlow').evaluate('e=>e.scrollWidth<=e.clientWidth+1'), width

    def members(box, expected):
        expect(box).to_contain_text('Configured members · ' + str(len(expected)))
        rows = box.locator('li')
        expect(rows).to_have_count(len(expected))
        for name, label in expected.items():
            expect(rows.filter(has_text=name).locator('b')).to_have_text(label)

    at('#vFormat').select_option('merge')
    at('#vSelectionBuilder > summary').click()
    at('#vSelectionGenerate').click()
    open_trace()
    for address, side in [('192.0.2.25', 'a'), ('192.0.2.210', 'b')]:
        at('#vFlowSource').fill(address)
        trace()
        expect(after).to_contain_text('Priority group activation is off')
        members(after, {'/Common/steer91_' + side + ':8443': 'Eligible if healthy'})

    config.click()
    at('#vTierBuilder > summary').click()
    expect(at('#vTierCase')).to_have_value('minimum-1')
    at('#vTierProfile').select_option('apm,ltm' if width == 320 else 'asm,ltm')
    at('#vTierBuilder').get_by_text('Preview nodes, pool and HTTP virtual server', exact=True).click()
    preview = at('#vTierBuilder pre')
    expect(preview).to_be_visible()
    assert at('#vTierBuilder').evaluate('e=>e.scrollWidth<=e.clientWidth+1'), width
    original_listener = editor.input_value()
    page.once('dialog', lambda d: d.dismiss())
    at('#vTierGenerate').click()
    expect(editor).to_have_value(original_listener)
    expect(at('#vItems')).to_be_empty()
    page.once('dialog', lambda d: d.accept())
    at('#vTierGenerate').click()
    open_trace()
    example = preview.text_content()
    expect(editor).to_have_value(example)
    expect(at('#vFlowDestination')).to_have_value('198.51.100.95')
    expect(at('#vFlowPort')).to_have_value('80')
    trace()
    members(after, {'/Common/tier91_a:8080': 'Eligible if healthy',
                    '/Common/tier91_b:8080': 'Eligible if healthy', '/Common/tier91_c:8080': 'Standby'})
    expect(after).to_contain_text('2 eligible if healthy')
    config.click()
    # Even with the same listener name, an expanded customer pool no
    # longer matches the fixed example and must lose the sample defaults.
    nodes = ''.join('ltm node /Common/extra' + str(i) + ' { address 192.0.2.' + str(i) + ' }\n'
                    for i in range(61, 64))
    additions = ''.join('/Common/extra' + str(i) + ':8080 { address 192.0.2.' + str(i) +
                        ' priority-group 3 } ' for i in range(61, 64))
    editor.fill(nodes + example.replace('} min-active-members', additions + '} min-active-members'))
    expect(at('#vFlow')).to_have_count(0)
    at('#vRun').click()
    open_trace()
    expect(at('#vFlowDestination')).to_have_value('198.51.100.91')
    expect(at('#vFlowPort')).to_have_value('443')
    trace()
    expect(after).to_contain_text('No matching virtual server')
    at('#vFlowDestination').fill('198.51.100.95')
    at('#vFlowPort').fill('80')
    trace()
    expect(after).to_contain_text('Configured members · 6')
    last = after.locator('li').filter(has_text='/Common/extra63:8080')
    expect(last).to_be_hidden()
    after.get_by_text('Show remaining members · 1', exact=True).click()
    expect(last).to_be_visible()
    expect(last.locator('b')).to_have_text('Standby')
    config.click()
    at('#vTierGroup').select_option('status')
    at('#vTierCase').select_option('top-disabled')
    page.once('dialog', lambda d: d.accept())
    at('#vTierGenerate').click()
    open_trace()
    trace()
    members(after, {'/Common/tier91_a:8080': 'Disabled',
                    '/Common/tier91_b:8080': 'Disabled', '/Common/tier91_c:8080': 'Eligible if healthy'})
    expect(after).to_contain_text('1 eligible if healthy')
    config.click()
    at('#vFile').set_input_files({'name': 'bigip.conf', 'mimeType': 'text/plain', 'buffer': BASELINE.encode()})
    expect(at('#vBaseline')).to_contain_text('bigip.conf')
    original = {'/Common/a:8443': 'Eligible if healthy', '/Common/b:8443': 'Standby',
                '/Common/c:8443': 'Disabled'}
    active = {**original, '/Common/b:8443': 'Eligible if healthy'}
    unknown = {'/Common/a:8443': 'Unknown', '/Common/b:8443': 'Unknown', '/Common/c:8443': 'Disabled'}
    for minimum, extra in [(2, ''), (3, ''), (0, ''), (1, 'min-up-members 1')]:
        editor.fill(pool(minimum, extra))
        expect(at('#vFlow')).to_have_count(0)
        at('#vRun').click()
        open_trace()
        trace()
        members(before, original)
        expect(before).to_contain_text('Minimum active members · 1')
        expect(before).to_contain_text('1 eligible if healthy')
        # An unsupported threshold leaves the entire availability assessment unresolved.
        members(after, dict.fromkeys(original, 'Unknown') if extra else active)
        if extra:
            expect(after.locator('.flowAvailability')).to_contain_text('Availability unresolved')
            expect(after).to_contain_text('Priority eligibility unknown')
            expect(after).not_to_contain_text('eligible if healthy')
        elif not minimum:
            expect(after).to_contain_text('Priority group activation is off')
        else:
            expect(after).to_contain_text('Minimum active members · ' + str(minimum))
            expect(after).to_contain_text('2 eligible if healthy')
            if minimum == 3:
                expect(after).to_contain_text('cannot meet min-active-members')
            else:
                expect(after).not_to_contain_text('cannot meet min-active-members')
                page.evaluate('window.corruptPriority = true')
                trace()
                members(after, unknown)
                expect(after).to_contain_text('Priority eligibility unknown')
        config.click()
    for group, case, reason in [
            ('minimum', 'minimum-4', 'Capacity comparison'),
            ('status', 'all-forced', 'NO_BACKEND'),
            ('weights', 'member-set-ab', '0107007a'),
            ('weights', 'node-only-member', '0107007b'),
            ('limit', 'connection-limit--1', 'Input rejected'),
            ('monitor', 'monitor-three', 'Syntax rejected')]:
        at('#vTierGroup').select_option(group)
        at('#vTierCase').select_option(case)
        assert at('#vTierBuilder').evaluate('e=>e.scrollWidth<=e.clientWidth+1'), width
        proposal = preview.text_content()
        page.once('dialog', lambda d: d.accept())
        at('#vTierGenerate').click()
        results = at('#vItems')
        expect(results).to_contain_text(reason)
        if case in ('minimum-4', 'all-forced'):
            expect(results).to_contain_text('Accepted by the lab VE')
            expect(at('#vState')).to_have_text('Change blocked')
            expect(at('#vTx')).to_have_text('PASS')
            expect(at('#vSaveUndo')).to_be_disabled()
            expect(at('#vDownloadConf')).to_be_disabled()
        original = verdict()
        results.get_by_text('Compare a lab alternative', exact=True).click()
        results.get_by_role('button', name='Check alternative offline').click()
        expect(results).to_contain_text('The original proposal is unchanged.')
        expect(editor).to_have_value(proposal)
        expect(at('#vSend')).to_be_disabled()
        assert verdict() == original
        config.click()
    assert not errors, errors
    page.close()
    print(width, 'passed modeled priority groups, eligibility, standby and unknown cases', flush=True)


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
