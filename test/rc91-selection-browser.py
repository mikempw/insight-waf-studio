"""Check listener selection, local request traces and bound lab comparisons in Chrome."""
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
        request = route.request
        if request.url.startswith(origin) and request.method == 'GET':
            return route.continue_()
        errors.append('Unexpected network request')
        route.abort()

    page.route('**/*', local_only)
    page.goto(origin)
    at = page.locator
    if not at('#verifyDialog').is_visible():
        at('#openVerify').click()
    at('#vFormat').select_option('merge')
    at('#vSelectionBuilder > summary').click()
    builder = at('#vSelectionBuilder')
    group, case = at('#vSelectionGroup'), at('#vSelectionCase')
    pair, run = at('#vSelectionPair'), at('#vSelectionGenerate')
    editor, config = at('#vMerge'), at('[data-v=vConfig]')
    items, after = at('#vItems'), at('#vFlowAfter')
    profile = 'apm,ltm' if width == 320 else 'asm,ltm'
    expect(group).to_have_value('source')
    expect(case).to_have_value('disjoint')
    expect(pair).to_contain_text('192.0.2.0/25')
    expect(pair).to_contain_text('192.0.2.128/25')
    at('#vSelectionProfile').select_option(profile)
    builder.get_by_text('Preview both virtual servers and pools', exact=True).click()
    preview = builder.locator('pre')
    expect(preview).to_be_visible()
    indexed = page.evaluate("""async () => {
        const {default: data} = await import('./rc91-extended-data.mjs');
        return Object.hasOwn(data.receipts, 'selection');
    }""")

    def apply(replace=True, rejected=False):
        expected = preview.text_content()
        assert expected.count('ltm virtual /Common/steer91_') == 2
        assert builder.evaluate('el=>el.scrollWidth<=el.clientWidth+1'), (case.input_value(), width)
        assert case.evaluate('el=>el.getBoundingClientRect().right<=innerWidth'), width
        if replace:
            previous = editor.input_value()
            expect(items).to_be_empty()
            replace_draft(page, run, False)
            expect(editor).to_have_value(previous)
            expect(items).to_be_empty()
            replace_draft(page, run, True)
        else:
            run.click()
        expect(at('#vReview')).to_be_visible()
        expect(at('#vBaseline')).to_contain_text(profile.upper().replace(',', ' + '))
        expect(editor).to_have_value(expected)
        expect(at('#vSend')).to_be_disabled()
        if indexed:
            if rejected:
                expect(items).to_contain_text('Rejected by MCPD')
                expect(items).to_contain_text('01070333')
            else:
                expect(items).to_contain_text('Accepted by the lab VE')
                expect(items).not_to_contain_text('Rejected by MCPD')
        else:
            expect(items).not_to_contain_text('Accepted by the lab VE')
            expect(items).not_to_contain_text('Rejected by MCPD')
        at('#vFlow > summary').click()
        expect(at('#vFlowRun')).to_be_visible()
        expect(at('#vFlow')).to_contain_text('No packets are sent')
        return expected

    def trace(side):
        expect(at('#vFlowResult')).to_be_empty()
        at('#vFlowRun').click()
        expect(after).to_contain_text('/Common/steer91_' + side + '_vip')
        expect(after).to_contain_text('/Common/steer91_' + side + '_pool')
        expect(after).not_to_contain_text('/Common/steer91_' + ('a' if side == 'b' else 'b') + '_pool')
        expect(at('#vSend')).to_be_disabled()

    intact = apply(replace=False)
    trace('a')
    at('#vFlowSource').fill('192.0.2.210')
    trace('b')
    expect(editor).to_have_value(intact)
    config.click()
    case.select_option('nested')
    apply()
    expect(at('#vTx')).to_have_text('PASS')
    expect(at('#vSaveUndo')).to_be_enabled()
    at('#vFlowSource').fill('192.0.2.25')
    trace('b')
    expect(after).to_contain_text('Verify TMM selection with traffic')
    expect(at('#vSend')).to_be_disabled()
    config.click()
    group.select_option('vlan')
    case.select_option('vlan-+b-+g-same')
    expect(pair).to_contain_text('Only blue')
    expect(pair).to_contain_text('Only green')
    expect(builder).to_contain_text('/Common/steer91_blue')
    scoped = apply()
    expect(at('#vFlowVlan')).to_have_value('')
    at('#vFlowRun').click()
    expect(after).to_contain_text('Specify the ingress VLAN')
    expect(after).not_to_contain_text('Configured pool')
    for vlan, side in [('blue', 'a'), ('green', 'b')]:
        at('#vFlowVlan').fill('/Common/steer91_' + vlan)
        trace(side)
    expect(editor).to_have_value(scoped)
    config.click()
    group.select_option('protocol')
    case.select_option('protocol')
    apply()
    trace('a')
    at('#vFlowProtocol').select_option('udp')
    trace('b')
    config.click()
    group.select_option('endpoint')
    case.select_option('same')
    duplicate = apply(rejected=True)
    expect(at('#vState')).to_have_text('Change blocked')
    expect(at('#vSaveUndo')).to_be_disabled()
    at('#vFlowRun').click()
    expect(at('#vFlowStatus')).to_have_text('Proposed path unavailable')
    expect(after).not_to_contain_text('_pool')
    compare = items.get_by_text('Compare a lab alternative', exact=True)
    if indexed:
        compare.click()
        items.get_by_role('button', name='Check alternative offline').click()
        expect(items).to_contain_text('The original proposal is unchanged.')
        expect(editor).to_have_value(duplicate)
        expect(at('#vState')).to_have_text('Change blocked')
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vSend')).to_be_disabled()
    else:
        expect(compare).to_have_count(0)
    config.click()
    editor.fill(duplicate.replace('steer91_', 'edited_'))
    expect(items).to_be_empty()
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(items).not_to_contain_text('Rejected by MCPD')
    expect(items).not_to_contain_text('Accepted by the lab VE')
    expect(compare).to_have_count(0)
    expect(at('#vSend')).to_be_disabled()
    assert not errors, errors
    page.close()
    print(width, 'listener selection, traces and duplicate handling passed, paired lookup', indexed, flush=True)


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
