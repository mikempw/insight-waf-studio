"""Exercise the packaged multi-module merge and TMSH forecast paths."""
import os
from http.server import ThreadingHTTPServer
from pathlib import Path
from runpy import run_path
from threading import Thread
from playwright.sync_api import expect, sync_playwright

Assets = run_path(str(Path(__file__).with_name('rc88-generator-browser.py')))['Assets']


def replace_draft(page, button, accept):
    prompts = []

    def respond(dialog):
        prompts.append((dialog.type, dialog.message))
        dialog.accept() if accept else dialog.dismiss()

    page.once('dialog', respond)
    button.click()
    assert len(prompts) == 1 and prompts[0][0] == 'confirm' and 'Replace' in prompts[0][1], prompts


def check_transport(page, recorded):
    # Start from the linked service with every optional attachment enabled.
    at = page.locator
    compare = page.get_by_role('checkbox', name='Compare TCP and UDP')
    compare.check()
    expect(at('#vStackPrefix')).to_have_value('flow91')
    expect(at('#vStackMissing')).to_be_disabled()
    expect(at('#vStackProtocol')).to_have_value('udp')
    expect(at('#vStackScope')).to_contain_text('does not verify TMM traffic')
    expect(at('#vStackRemedy')).to_contain_text('TCP profile')
    assert at('#vStackBuilder').evaluate('el=>el.scrollWidth<=el.clientWidth+1')
    udp = at('#vStackPreview').text_content()
    assert udp.count(':443 ip-protocol udp ') == 1
    # Other attached policies may independently use UDP.
    tcp = udp.replace(':443 ip-protocol udp ', ':443 ip-protocol tcp ')
    at('#vStackProtocol').select_option('tcp')
    assert at('#vStackPreview').text_content() == tcp
    expect(at('#vStackFix')).to_be_hidden()
    at('#vStackProtocol').select_option('udp')
    replace_draft(page, at('#vStackGenerate'), True)
    expect(at('#vReview')).to_be_visible()
    expect(at('#vMerge')).to_have_value(udp)
    expect(at('#vState')).to_have_text('Change blocked')
    expect(at('#vTx')).to_have_text('FAIL')
    expect(at('#vSaveUndo')).to_be_disabled()
    expect(at('#vSend')).to_be_disabled()
    if recorded:
        expect(at('#vItems')).to_contain_text('Rejected by MCPD')
        expect(at('#vItems')).to_contain_text('01070734')
    at('[data-v=vConfig]').click()
    fix = page.get_by_role('button', name='Use TCP and verify offline')
    replace_draft(page, fix, False)
    expect(at('#vStackProtocol')).to_have_value('udp')
    expect(at('#vMerge')).to_have_value(udp)
    expect(at('#vState')).to_have_text('Change blocked')
    replace_draft(page, fix, True)
    expect(at('#vReview')).to_be_visible()
    expect(at('#vMerge')).to_have_value(tcp)
    expect(at('#vStackProtocol')).to_have_value('tcp')
    expect(at('#vItems')).to_contain_text('does not list')
    expect(at('#vSaveUndo')).to_be_disabled()
    expect(at('#vSend')).to_be_disabled()
    if recorded:
        expect(at('#vItems')).to_contain_text('Accepted by the lab VE')
        expect(at('#vItems')).not_to_contain_text('Rejected by MCPD')
        rehearse = page.get_by_role('button', name='Rehearse rollback offline', exact=True)
        rehearse.click()
        expect(at('#vItems')).to_contain_text('An incomplete inverse failed as expected', timeout=20000)
        expect(at('#vItems')).to_contain_text('live rollback is unverified')
        expect(at('#vItems')).not_to_contain_text('Rehearsal incomplete')
        expect(at('#vMerge')).to_have_value(tcp)
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vSend')).to_be_disabled()
    at('[data-v=vConfig]').click()
    compare.uncheck()
    expect(at('#vStackPrefix')).to_have_value('st91')
    expect(at('#vStackMissing')).to_be_enabled()
    expect(at('#vStackProtocol')).to_be_hidden()


def check_listener_remedy(page, profile, index):
    at = page.locator
    before = at('#vMerge').input_value()
    if not at('#vRemedyBuilder').evaluate('e => e.open'):
        at('#vRemedyBuilder > summary').click()
    # Locate the archived listener by its identity, independent of menu order.
    position, original, broken = page.evaluate("""async index => {
        const {default: data} = await import('./rc91-remedy-data.mjs');
        const i = data.examples.findIndex(r => r.part === 'transport' && r.index === index);
        return [i, data.examples[i].original, data.examples[i].broken];
    }""", index)
    if index == 91:
        alternative = original.replace('ip-protocol udp profiles { /Common/udp',
                                       'ip-protocol tcp profiles { /Common/tcp')
        assert broken == alternative.replace('context clientside', 'context serverside')
    else:
        protocol, other = ('udp', 'tcp') if index == 73 else ('tcp', 'udp')
        alternative = original.replace(':443 ', ':53 ')
        assert broken == alternative.replace('ip-protocol ' + protocol, 'ip-protocol ' + other)
    assert alternative != original
    at('#vRemedyCase').select_option(str(position))
    at('#vRemedyProfile').select_option(profile)
    mode = at('#vRemedyMode')
    mode.select_option('original')
    button = at('#vRemedyCheck')
    if not at('#vRemedyDrafts details').evaluate('e => e.open'):
        at('#vRemedyDrafts details > summary').click()
    preview = at('#vRemedyDrafts pre')
    expect(preview).to_be_visible()
    assert preview.text_content() == original
    assert at('#vRemedyBuilder').evaluate('el=>el.scrollWidth<=el.clientWidth+1')
    replace_draft(page, button, False)
    expect(at('#vMerge')).to_have_value(before)
    replace_draft(page, button, True)
    expect(at('#vReview')).to_be_visible()
    expect(at('#vMerge')).to_have_value(original)
    expect(at('#vBaseline')).to_contain_text(profile.upper().replace(',', ' + '))
    expect(at('#vItems')).to_contain_text('Accepted by the lab VE')
    expect(at('#vItems')).to_contain_text('UDP_CLIENTSSL_REVIEW' if index == 91 else 'DNS_SCOPE')
    expect(at('#vTx')).to_have_text('PASS')
    expect(at('#vBack')).to_have_text('Verified')
    expect(at('#vRisk')).to_have_text('BLOCK')
    expect(at('#vState')).to_have_text('Change blocked')
    expect(at('#vDownloadConf')).to_be_disabled()
    expect(at('#vScript')).to_contain_text('delete ltm virtual /Common/flow91_listener')
    expect(at('#vSaveUndo')).to_be_disabled()
    expect(at('#vSend')).to_be_disabled()
    page.get_by_role('button', name='Rehearse rollback offline', exact=True).click()
    expect(at('#vItems')).to_contain_text('Both VEs accepted this different declaration', timeout=20000)
    expect(at('#vItems')).to_contain_text('The original change remains blocked')
    expect(at('#vItems')).not_to_contain_text('Rehearsal incomplete')
    expect(at('#vMerge')).to_have_value(original)
    expect(at('#vSaveUndo')).to_be_disabled()
    expect(at('#vSend')).to_be_disabled()
    assert alternative in at('#vItems details pre').all_text_contents()
    at('[data-v=vConfig]').click()
    expect(mode).to_have_value('original')
    expect(at('#vRemedyProfile')).to_have_value(profile)
    mode.select_option('alternative')
    assert preview.text_content() == alternative
    expect(at('#vItems')).to_be_empty()
    replace_draft(page, button, False)
    expect(at('#vMerge')).to_have_value(original)
    replace_draft(page, button, True)
    expect(at('#vReview')).to_be_visible()
    expect(at('#vMerge')).to_have_value(alternative)
    expect(at('#vItems')).to_contain_text('Accepted by the lab VE')
    expect(at('#vTx')).to_have_text('PASS')
    expect(at('#vBack')).to_have_text('Verified')
    expect(at('#vSend')).to_be_disabled()
    at('[data-v=vConfig]').click()
    mode.select_option('broken')
    assert preview.text_content() == broken
    assert at('#vRemedyBuilder').evaluate('el=>el.scrollWidth<=el.clientWidth+1')
    replace_draft(page, button, True)
    expect(at('#vReview')).to_be_visible()
    expect(at('#vMerge')).to_have_value(broken)
    expect(at('#vState')).to_have_text('Change blocked')
    expect(at('#vTx')).to_have_text('FAIL')
    expect(at('#vItems')).to_contain_text('Rejected by MCPD')
    expect(at('#vItems')).to_contain_text('01070734' if index == 91 else '01070096')
    expect(at('#vItems')).not_to_contain_text('Accepted by the lab VE')
    expect(at('#vSaveUndo')).to_be_disabled()
    expect(at('#vSend')).to_be_disabled()
    at('[data-v=vConfig]').click()


def check_protocol_commands(page):
    at = page.locator
    # These match the udp-tcp and udp forward-only protocol trials. The
    # service builder changes ip-protocol instead and uses merge receipts.
    mismatch = (
        'create ltm node /Common/qa_backend_a address 192.0.2.101\n'
        'create ltm pool /Common/qa_origin members add { /Common/qa_backend_a:8080 { } } monitor /Common/tcp\n'
        'create ltm virtual /Common/qa_vip destination /Common/198.51.100.10:443 ip-protocol udp '
        'pool /Common/qa_origin profiles add { /Common/tcp { context all } }'
    )
    corrected = mismatch.replace('/Common/tcp { context all }', '/Common/udp { context all }')
    at('[data-v=vConfig]').click()
    at('#vBatch').fill(mismatch)
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(at('#vState')).to_have_text('Change blocked')
    expect(at('#vTx')).to_have_text('Rejected by MCPD')
    expect(at('#vItems')).to_contain_text('Both lab VEs rejected these commands with 01070096')
    expect(at('#vItems')).to_contain_text('No change was committed')
    expect(at('#vSaveUndo')).to_be_disabled()
    expect(at('#vSend')).to_be_disabled()
    button = page.get_by_role('button', name='Review tested alternative')
    replace_draft(page, button, False)
    expect(at('#vBatch')).to_have_value(mismatch)
    expect(at('#vState')).to_have_text('Change blocked')
    replace_draft(page, button, True)
    expect(at('#vBatch')).to_have_value(corrected)
    expect(at('#vItems')).to_contain_text('Both lab VEs accepted these commands')
    expect(at('#vItems')).to_contain_text('validation-only transactions')
    expect(at('#vTx')).to_have_text('Lab accepted')
    expect(at('#vBack')).to_have_text('Device unknown')
    expect(button).to_have_count(0)
    expect(at('#vSaveUndo')).to_be_disabled()
    expect(at('#vSend')).to_be_disabled()
    # The evidence must not survive a one-name edit to an accepted proposal.
    at('[data-v=vConfig]').click()
    at('#vBatch').fill(corrected.replace('qa_vip', 'qa_other'))
    at('#vRun').click()
    expect(at('#vItems')).to_contain_text('MCPD result unknown')
    expect(at('#vItems')).not_to_contain_text('Both lab VEs accepted these commands')
    expect(button).to_have_count(0)
    expect(at('#vSend')).to_be_disabled()


def check_operational_alternatives(browser, origin, width):
    page = browser.new_page(viewport={'width': width, 'height': 860})
    page.goto(origin)
    at = page.locator
    if not at('#verifyDialog').is_visible():
        at('#openVerify').click()
    at('#vFormat').select_option('merge')
    at('#vPairBuilder > summary').click()
    at('#vPairProfile').select_option('apm,ltm' if width == 320 else 'asm,ltm')
    at('#vPairGenerate').click()
    expect(at('#vReview')).to_be_visible()
    rows = page.evaluate("""async () => {
        const {default: data} = await import('./rc91-remedy-data.mjs');
        const {correctionRisk} = await import('./rc88-accepted-review.mjs');
        const selected = data.examples.filter(r => correctionRisk(r.original)).map(r => r.original);
        const original = selected.map(text => text.replaceAll(/\\/Common\\/(vx|shopwest)_/g, '/Common/qa_'));
        return [...new Set([...selected, ...original])];
    }""")
    assert len(rows) == 12
    for text in rows:
        at('[data-v=vConfig]').click()
        at('#vMerge').fill(text)
        at('#vRun').click()
        expect(at('#vReview')).to_be_visible()
        expect(at('#vItems')).to_contain_text('Accepted by the lab VE')
        expect(at('#vState')).to_have_text('Change blocked')
        expect(at('#vTx')).to_have_text('PASS')
        expect(at('#vBack')).to_have_text('Verified')
        page.get_by_role('button', name='Rehearse rollback offline', exact=True).click()
        expect(at('#vItems')).to_contain_text('remains blocked for traffic risk')
        expect(at('#vItems')).to_contain_text('Separate lab example')
        expect(at('#vMerge')).to_have_value(text)
        expect(at('#vRisk')).to_have_text('BLOCK')
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vSend')).to_be_disabled()
    at('[data-v=vConfig]').click()
    at('#vMerge').fill(rows[0] + ' ')
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(at('#vItems')).not_to_contain_text('Accepted by the lab VE')
    expect(page.get_by_role('button', name='Rehearse rollback offline', exact=True)).to_have_count(0)
    page.close()
    print(width, 'passed operational holds and separate alternatives', flush=True)


def check_group_alternative(browser, origin, width):
    page = browser.new_page(viewport={'width': width, 'height': 850})
    page.goto(origin)
    at = page.locator
    if not at('#verifyDialog').is_visible():
        at('#openVerify').click()
    at('#vFormat').select_option('merge')
    at('#vPairBuilder > summary').click()
    at('#vPairProfile').select_option('apm,ltm')
    at('#vPairGenerate').click()
    expect(at('#vReview')).to_be_visible()
    at('[data-v=vConfig]').click()
    source = 'cm device-group /Common/qa_group { type sync-only devices { /Common/qa_missing { } } }\n'
    at('#vMerge').fill(source)
    at('#vRun').click()
    expect(at('#vTx')).to_have_text('FAIL')
    page.get_by_text('Compare a lab alternative', exact=True).click()
    page.get_by_role('button', name='Check alternative offline').click()
    expect(at('#vItems')).to_contain_text('The inverse restored the modeled baseline.')
    expect(at('#vMerge')).to_have_value(source)
    expect(at('#vBack')).to_have_text('Blocked')
    expect(at('#vSaveUndo')).to_be_disabled()
    expect(at('#vSend')).to_be_disabled()
    # Frozen triples #86. The original profile cannot establish a safe inverse.
    at('[data-v=vConfig]').click()
    change = ('pem policy /Common/rc91_pem { description qa }\n'
              'ltm lsn-pool /Common/rc91_lsn { members { 192.0.2.0/28 } }\n'
              'ltm profile analytics /Common/rc91_avr { defaults-from /Common/analytics }\n')
    at('#vMerge').fill(change)
    at('#vRun').click()
    expect(at('#vTx')).to_have_text('REVIEW')
    page.get_by_role('button', name='Rehearse rollback offline', exact=True).click()
    expect(at('#vItems')).to_contain_text('AVR, CGNAT, PEM')
    expect(at('#vItems')).to_contain_text('Neither appliance was reconfigured')
    page.get_by_text('Separate lab example · APM + AVR + CGNAT + LTM + PEM', exact=True).click()
    expect(at('#vItems')).to_contain_text('delete ltm lsn-pool /Common/rc91_lsn')
    expect(at('#vMerge')).to_have_value(change)
    expect(at('#vBack')).to_have_text('Blocked')
    expect(at('#vSaveUndo')).to_be_disabled()
    expect(at('#vSend')).to_be_disabled()
    page.close()


def exercise(browser, origin, width, recorded=True):
    if recorded:
        check_group_alternative(browser, origin, width)
        check_operational_alternatives(browser, origin, width)
    page = browser.new_page(viewport={'width': width, 'height': 850})
    errors = []
    page.on('pageerror', lambda err: errors.append(str(err)))
    page.set_default_timeout(8000)
    page.goto(origin)
    at = page.locator
    if not at('#verifyDialog').is_visible():
        at('#openVerify').click()
    at('#vFormat').select_option('merge')
    at('#vPairBuilder > summary').click()
    at('#vPairFirst').select_option('apm')
    at('#vPairSecond').select_option('afm')
    at('#vPairProfile').select_option('apm,ltm')
    assert at('#vPairBuilder').evaluate('el=>el.scrollWidth<=el.clientWidth+1')
    at('#vPairGenerate').click()
    expect(at('#vReview')).to_be_visible()
    expect(at('#vItems')).to_contain_text('Offline merge')
    expect(at('#vItems')).to_contain_text('does not list AFM')
    expect(at('#vItems')).to_contain_text('Forward check only')
    expect(at('#vSaveUndo')).to_be_disabled()
    expect(at('#vSend')).to_be_disabled()
    if recorded:
        expect(at('#vItems')).to_contain_text('Accepted by the lab VE')
        check = page.get_by_role('button', name='Rehearse rollback offline', exact=True)
        check.click()
        expect(at('#vItems')).to_contain_text('An incomplete inverse failed as expected', timeout=20000)
        expect(check).to_be_disabled()
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vSend')).to_be_disabled()
    at('[data-v=vConfig]').click()
    original = at('#vMerge').input_value()
    at('#vPairVariant').select_option('controls')
    expect(at('#vItems')).to_be_empty()
    at('#vRun').click()
    expect(at('#vState')).to_have_text('Input needed')
    page.once('dialog', lambda d: d.dismiss())
    at('#vPairGenerate').click()
    expect(at('#vMerge')).to_have_value(original)
    page.once('dialog', lambda d: d.accept())
    at('#vPairGenerate').click()
    expect(at('#vReview')).to_be_visible()
    expect(at('#vItems')).not_to_contain_text('Accepted by the lab VE')
    expect(at('#vState')).to_have_text('Change blocked')
    expect(at('#vSend')).to_be_disabled()
    at('[data-v=vConfig]').click()
    if recorded:
        expect(at('#vItems')).to_contain_text('Rejected by MCPD')
        # Control 0 used to stop at REVIEW. The stricter missing-pool
        # finding must still bind the original appliance rejection.
        at('#vPairFirst').select_option('ltm')
        at('#vPairSecond').select_option('asm')
        expect(at('#vPairVariant')).to_have_value('controls')
        expect(at('#vItems')).to_be_empty()
        replace_draft(page, at('#vPairGenerate'), True)
        expect(at('#vReview')).to_be_visible()
        expect(at('#vState')).to_have_text('Change blocked')
        expect(at('#vTx')).to_have_text('FAIL')
        expect(at('#vBack')).to_have_text('Blocked')
        expect(at('#vItems')).to_contain_text('Rejected by MCPD (01020056)')
        expect(at('#vItems').get_by_role('button', name='Rehearse rollback offline')).to_have_count(0)
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vSend')).to_be_disabled()
        at('[data-v=vConfig]').click()
        replace_draft(page, at('#vPairFix'), True)
        expect(at('#vReview')).to_be_visible()
        expect(at('#vTx')).to_have_text('PASS')
        expect(at('#vItems')).to_contain_text('Accepted by the lab VE')
        expect(at('#vItems')).not_to_contain_text('Rejected by MCPD')
        expect(at('#vSend')).to_be_disabled()
        at('[data-v=vConfig]').click()
        for vlan in ['vlan', 'edge91_vlan']:
            draft = 'asm policy /Common/edge91_waf { }\nnet vlan /Common/'+vlan+' { tag 301 }\n'
            at('#vMerge').fill(draft)
            at('#vRun').click()
            expect(at('#vReview')).to_be_visible()
            if vlan == 'vlan':
                expect(at('#vState')).to_have_text('Change blocked')
                expect(at('#vTx')).to_have_text('FAIL')
                expect(at('#vItems')).to_contain_text('01070088')
                expect(at('#vSaveUndo')).to_be_disabled()
            else:
                expect(at('#vItems')).to_contain_text('Accepted by the lab VE')
            at('[data-v=vConfig]').click()
    at('#vStackBuilder > summary').click()
    for field in ['Asm','Apm','Afm','Dns','Net','Missing']:
        at('#vStack'+field).check()
    expect(at('#vStackTransport')).to_be_disabled()
    assert at('#vStackBuilder').evaluate('el=>el.scrollWidth<=el.clientWidth+1')
    expect(at('#vStackRemedy')).to_contain_text('st91_edge')
    page.once('dialog', lambda d: d.accept())
    at('#vStackGenerate').click()
    expect(at('#vReview')).to_be_visible()
    expect(at('#vState')).to_have_text('Change blocked')
    expect(at('#vItems')).not_to_contain_text('Accepted by the lab VE')
    expect(at('#vSaveUndo')).to_be_disabled()
    broken = at('#vMerge').input_value()
    assert 'st91_missing' in broken
    at('[data-v=vConfig]').click()
    at('#vStackFix').click()
    expect(at('#vStackMissing')).not_to_be_checked()
    expect(at('#vStackGenerate')).to_be_focused()
    page.once('dialog', lambda d: d.accept())
    at('#vStackGenerate').click()
    expect(at('#vReview')).to_be_visible()
    expect(at('#vMerge')).to_have_value(broken.replace('st91_missing','st91_edge'))
    expect(at('#vItems')).to_contain_text('Offline merge')
    expect(at('#vItems')).to_contain_text('does not list')
    expect(at('#vSend')).to_be_disabled()
    expect(at('#vSaveUndo')).to_be_disabled()
    at('[data-v=vConfig]').click()
    check_transport(page, recorded)
    at('#vStackPrefix').fill('illegal/')
    expect(at('#vStackGenerate')).to_be_disabled()
    at('#vStackPrefix').fill('sampleSite')
    at('#vStackTransport').check()
    expect(at('#vStackPrefix')).to_have_value('sampleSite')
    at('#vStackTransport').uncheck()
    expect(at('#vStackPrefix')).to_have_value('sampleSite')
    page.once('dialog', lambda d: d.accept())
    at('#vStackGenerate').click()
    expect(at('#vReview')).to_be_visible()
    expect(at('#vItems')).not_to_contain_text('Accepted by the lab VE')
    assert 'sampleSite_service' in at('#vMerge').input_value()
    at('[data-v=vConfig]').click()
    if recorded:
        for index in (91, 73, 74):
            check_listener_remedy(page, 'apm,ltm' if width == 375 else 'asm,ltm', index)
    at('#vClear').click()
    draft = 'create net vlan /Common/site tag 304\ncreate net self /Common/site_self address 192.0.2.2/24 vlan /Common/unavailable allow-service none'
    at('#vBatch').fill(draft)
    at('#vRun').click()
    expect(at('#vItems')).to_contain_text('MCPD result unknown')
    expect(at('#vState')).not_to_have_text('Offline checks passed')
    expect(at('#vSend')).to_be_disabled()
    if recorded:
        # Compare a missing key with and without the cleanup command.
        change = 'create ltm profile client-ssl /Common/qa_ssl_file defaults-from /Common/clientssl cert /Common/default.crt key /Common/missing.key'
        for cleanup in [True, False]:
            at('[data-v=vConfig]').click()
            at('#vBatch').fill(change + ('\ndelete ltm profile client-ssl /Common/qa_ssl_file' if cleanup else ''))
            at('#vRun').click()
            expect(at('#vReview')).to_be_visible()
            expect(at('#vSend')).to_be_disabled()
            if cleanup:
                expect(at('#vItems')).to_contain_text('Cleanup can hide an invalid change')
                expect(at('#vItems')).to_contain_text('missing references or conflicting profiles')
                expect(at('#vTx')).to_have_text('Cleanup only')
            else:
                expect(at('#vState')).to_have_text('Change blocked')
                expect(at('#vItems')).to_contain_text('rejected these commands')
        page.once('dialog', lambda d: d.accept())
        page.get_by_role('button',name='Review tested alternative').click()
        expect(at('#vBatch')).to_have_value(change.replace('missing.key','default.key'))
        expect(at('#vItems')).to_contain_text('accepted the batch for validation only')
        expect(at('#vSend')).to_be_disabled()
        check_protocol_commands(page)
    assert not errors, errors
    page.close()
    print(width, 'passed paired drafts, transport comparisons, corrections and edit isolation', flush=True)


if __name__ == '__main__':
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as p:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            browser = p.chromium.launch(executable_path=os.environ['BROWSER'])
            for width in (320, 375, 1280):
                exercise(browser, f'http://127.0.0.1:{server.server_port}/', width)
            browser.close()
        finally:
            server.shutdown()
