"""Paired warning comparisons never replace a proposal or release its deployment block."""
import json
import os
from http.server import ThreadingHTTPServer
from pathlib import Path
from runpy import run_path
import subprocess
from threading import Thread

from playwright.sync_api import expect, sync_playwright

TEST = Path(__file__).resolve().parent
Assets = run_path(str(TEST / 'rc88-generator-browser.py'))['Assets']


def samples():
    return json.loads(subprocess.check_output(['node', '--input-type=module', '-e', """
        import {prepareFull,selectCases} from './ve-corpus.mjs';
        await prepareFull();
        const proposal=(p,i)=>selectCases('rc88-full-asm-'+p)[i].text;
        const pairs=[[2,162,2,161],[2,163,2,161],['variants',40,'followup',108],
            ['followup',40,'remedies',44],[5,70,4,0],[5,71,5,59],[5,72,5,60],[5,73,5,61]];
        process.stdout.write(JSON.stringify(pairs.map(([p,i,q,j])=>[p===5,proposal(p,i),proposal(q,j)])));
    """], cwd=TEST))


def exercise(browser, origin, width, profile, rows):
    page = browser.new_page(viewport={'width': width, 'height': 880}, service_workers='block')
    page.set_default_timeout(10000)
    errors = []
    page.on('pageerror', lambda error: errors.append(str(error)))

    def local_only(route):
        if route.request.method == 'GET' and route.request.url.startswith(origin + '/'):
            return route.continue_()
        errors.append('Unexpected network request')
        route.abort()

    page.route('**/*', local_only)
    page.goto(origin + '/')
    at = page.locator
    at('#vFormat').select_option('merge')
    at('#vLabBaseline > summary').click()
    at('#vLabProfile').select_option(profile)
    at('#vUseLab').click()
    expect(at('#vBaseline')).to_contain_text(profile.upper().replace(',', ' + '))
    items = at('#vItems')
    compare = items.get_by_text('Compare a lab alternative', exact=True)
    for logging, change, corrected in rows:
        at('#vMerge').fill(change)
        expect(items).to_be_empty()
        at('#vRun').click()
        expect(at('#vReview')).to_be_visible()
        label = 'APM logging' if logging else 'Monitor timing'
        expect(items).to_contain_text(label + ' warning')
        renamed = '/Common/vx_health ' in change or '/Common/shopwest_health ' in change
        expect(items).to_contain_text('Monitor timing comparison' if renamed else
                                      'Both VEs warned about ' + ('access logging' if logging else 'monitor timing'))
        expect(items).not_to_contain_text('Accepted by the lab VE')
        expect(items).not_to_contain_text('Rejected by MCPD')
        expect(items).not_to_contain_text('Rehearse rollback offline')
        compare.click()
        panel = items.locator('details').filter(has=page.get_by_text('Compare a lab alternative', exact=True))
        assert panel.locator('pre').text_content() == corrected
        panel.get_by_role('button', name='Check alternative offline', exact=True).click()
        expect(panel).to_contain_text('The original proposal is unchanged.')
        if logging and profile == 'asm,ltm':
            expect(panel).to_contain_text('Rollback still needs verification.')
        else:
            expect(panel).to_contain_text('The inverse restored the modeled baseline.')
            if logging:
                expect(items).to_contain_text('Logging and access behavior remain unverified.')
        expect(at('#vMerge')).to_have_value(change)
        expect(at('#vState')).to_have_text('Change blocked')
        expect(at('#vBack')).to_have_text('Blocked')
        expect(at('#vRisk')).to_have_text('BLOCK')
        expect(at('#vScript')).to_be_empty()
        for control in ('#vSaveUndo', '#vDownloadConf', '#vSend'):
            expect(at(control)).to_be_disabled()
        assert panel.evaluate('(el)=>el.scrollWidth<=el.clientWidth+1')
        at('[data-v=vConfig]').click()
    at('#vMerge').fill(rows[-1][1] + ' ')
    expect(compare).to_have_count(0)
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(compare).to_have_count(0)
    expect(items).not_to_contain_text('APM logging warning')
    assert not errors and page.evaluate('window.downloads.length') == 0, errors
    page.close()
    print(width, profile, 'passed', len(rows), 'paired warning comparisons and stale edit', flush=True)


if __name__ == '__main__':
    rows = samples()
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as p:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            browser = p.chromium.launch(executable_path=os.environ['BROWSER'])
            for width, profile in [(320, 'apm,ltm'), (1280, 'asm,ltm')]:
                exercise(browser, f'http://127.0.0.1:{server.server_port}', width, profile, rows)
            browser.close()
        finally:
            server.shutdown()
