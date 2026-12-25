"""A synthetic inventory can explain modeled removal but cannot replace the selected baseline."""
from http.server import ThreadingHTTPServer
import os
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

Assets = run_path(str(Path(__file__).with_name('rc88-generator-browser.py')))['Assets']


def exercise(browser, origin, width):
    page = browser.new_page(viewport={'width': width, 'height': 880}, service_workers='block')
    page.set_default_timeout(10000)
    errors = []
    page.on('pageerror', lambda error: errors.append(str(error)))
    page.on('download', lambda _: errors.append('Unexpected download'))

    def local_only(route):
        if route.request.method == 'GET' and route.request.url.startswith(origin + '/'):
            return route.continue_()
        errors.append('Unexpected network request')
        route.abort()

    page.route('**/*', local_only)
    page.goto(origin + '/')
    at = page.locator
    if not at('#verifyDialog').is_visible():
        at('#openVerify').click()
    at('#vFormat').select_option('merge')
    at('#vPairBuilder > summary').click()
    profile = 'asm,ltm' if width == 320 else 'apm,ltm'
    at('#vPairProfile').select_option(profile)
    at('#vPairGenerate').click()
    expect(at('#vReview')).to_be_visible()
    pair, rule, late, udp, robin, firewall, access = page.evaluate("""async profile => {
        const {buildPair}=await import('./rc91-pair-builder.mjs');
        const {aclMergeExamples}=await import('./rc91-acl-merge.mjs');
        const {firewallExamples}=await import('./rc91-firewall-examples.mjs');
        const {httpchainsExamples}=await import('./rc91-httpchains-examples.mjs');
        const {sitesExamples}=await import('./rc91-sites-examples.mjs');
        const {queriesExamples}=await import('./rc91-queries-examples.mjs');
        const {failoverExamples}=await import('./rc91-failover-examples.mjs');
        return [buildPair({first:'ltm',second:'apm',profile}).proposal,aclMergeExamples()[3].text,
                sitesExamples()[7].text,queriesExamples()[13].text,failoverExamples()[54].text,
                firewallExamples()[4].text,httpchainsExamples()[56].text];
    }""", profile)
    panel = at('#vSyntheticInventory')
    button = page.get_by_role('button', name='Rehearse rollback offline', exact=True)

    def unchanged(change):
        expect(at('#vTx')).to_have_text('REVIEW')
        expect(at('#vBack')).to_have_text('Blocked')
        expect(at('#vRisk')).to_have_text('BLOCK')
        expect(at('#vState')).to_have_text('Change blocked')
        expect(at('#vPairProfile')).to_have_value(profile)
        expect(at('#vMerge')).to_have_value(change)
        expect(at('#vScript')).to_be_empty()
        assert page.evaluate('window.downloads.length') == 0
        for control in ('#vSaveUndo', '#vDownloadConf', '#vSend'):
            expect(at(control)).to_be_disabled()

    gtm = ','.join(sorted({'gtm', *profile.split(',')}))
    protected = ','.join(sorted({'asm', *gtm.split(',')}))
    for change, code, reason, modules, omissions in (
        (pair, 'NO_BACKEND', 'no administratively enabled backend address', 'apm,asm,ltm,swg', 3),
        (firewall, 'AFM_ATTACHMENT_REVIEW', 'policy before its listener', 'afm,' + profile, 4),
        (access, 'ACCESS_PROFILE_REVIEW', 'no configured decision path', 'apm,asm,ltm', 9),
        (rule, 'AFM_DETACHED', 'No listener uses this rule', 'afm,' + profile, 0),
        (late, 'DNS_SITE_ORDER', 'each prerequisite precedes its consumers', gtm, 7),
        (udp, 'DNS_QUERY_TRANSPORT', 'Configure both TCP and UDP', gtm, 12),
        (robin, 'DNS_SITE_METHOD', 'Round-robin does not establish ordered site failover', protected, 15),
    ):
        at('[data-v=vConfig]').click()
        at('#vMerge').fill(change)
        expect(panel).to_have_count(0)
        at('#vRun').click()
        expect(at('#vReview')).to_be_visible()
        unchanged(change)
        expect(button, f'{width}px {profile} {code} needs matching recorded evidence').to_be_visible()
        button.click()
        # A complete rehearsal starts a fresh worker for each omitted step.
        expect(panel, f'{width}px {profile} {code} inventory').to_be_visible(timeout=20000)
        expect(button).to_be_disabled()
        summary = panel.locator('summary')
        expect(summary).to_have_text('Synthetic inventory · Deployment blocked')
        assert not panel.evaluate('(el)=>el.open')
        summary.click()
        expect(panel.locator('strong')).to_have_text(modules.upper().replace(',', ' + '))
        expect(panel).to_contain_text(code + ' · ')
        expect(panel).to_contain_text(reason)
        expect(panel).to_contain_text('targeted the wrong object')
        if omissions:
            expect(panel).to_contain_text(f'blocked all {omissions} attempts with a missing step')
        else:
            expect(panel).not_to_contain_text('missing step')
        expect(panel).to_contain_text('no traffic was tested')
        expect(panel).to_contain_text('no live rollback was performed')
        expected = page.evaluate("""async modules =>
            (await import('./merge-generator.mjs')).modeledBaseline(modules)""", modules)
        assert panel.locator('pre').text_content() == expected
        expect(panel.locator('button, a, code, input, textarea, script')).to_have_count(0)
        expect(at('#vItems')).not_to_contain_text('Example inverse only')
        expect(panel).not_to_contain_text('delete ')
        assert panel.evaluate('(el)=>el.scrollWidth<=el.clientWidth+1')
        unchanged(change)

    at('[data-v=vConfig]').click()
    at('#vMerge').fill(rule.replace('/Common/qa_rules', '/Common/local_rules'))
    expect(panel).to_have_count(0)
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(panel).to_have_count(0)
    expect(button).to_have_count(0)
    expect(at('#vSend')).to_be_disabled()
    assert not errors, errors
    page.close()
    print(width, 'passed blocked synthetic inventories, profile isolation and edit invalidation', flush=True)


if __name__ == '__main__':
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as p:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            browser = p.chromium.launch(executable_path=os.environ['BROWSER'])
            for size in (320, 1280):
                exercise(browser, f'http://127.0.0.1:{server.server_port}', size)
            browser.close()
        finally:
            server.shutdown()
