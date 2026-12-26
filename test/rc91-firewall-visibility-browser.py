"""Configuration acceptance never establishes TMM enforcement or delivery."""
import json
import os
import subprocess
import sys
from functools import lru_cache
from http.server import ThreadingHTTPServer
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

TEST = Path(__file__).resolve().parent
fixture = run_path(str(TEST / 'rc91-component-browser.py'))
Assets, digest = fixture['Assets'], fixture['digest']
ENFORCED = 'AFM_ENFORCEMENT_UNVERIFIED'
STAGED = 'AFM_STAGE_ONLY'
BOTH = 'AFM_BOTH_MODES'
DETACHED = 'AFM_NO_LISTENER'
LABELS = {
    ENFORCED: 'Enforced policy requested', STAGED: 'Staged policy only',
    BOTH: 'Enforced and staged policies', DETACHED: 'No listener reference found'
}


@lru_cache(maxsize=1)
def examples():
    return json.loads(subprocess.check_output(['node', '--input-type=module', '-e', """
      import assert from 'node:assert/strict';
      import {prepareFull,selectCases} from './test/ve-corpus.mjs';
      import {readReceipt} from './scripts/rc91-review-baseline.mjs';
      import {modeledBaseline} from './public/merge-generator.mjs';
      await prepareFull();
      function row(part,index,status='ACCEPTED'){
        const r=readReceipt(part);
        assert.ok(r.validationOnly&&r.unchanged&&!r.deploymentEnabled);
        assert.deepEqual(r.reports.map(side=>side[index][1]),[status,status]);
        return selectCases('rc88-full-asm-'+part)[index].text;
      }
      process.stdout.write(JSON.stringify({
        enforced:row('firewall',0),staged:row('firewall',40),both:row('firewall',37),
        rejected:row('firewall',2,'MCPD_REJECTED'),other:row('sites',0),access:row('stacks',14),
        rule:row('aclmerge',3),unrelated:row('pairs',2),
        first:row(0,77),second:row(0,81),detached:row(1,168),
        base:'#TMSH-VERSION: 17.5.1.6\\n'+modeledBaseline('afm,asm,ltm')
      }));
    """], cwd=TEST.parent))


def exercise(browser, origin, width):
    data = examples()
    origin = origin.rstrip('/') + '/'
    page = browser.new_page(viewport={'width': width, 'height': 880}, service_workers='block')
    page.set_default_timeout(10000)
    errors = []
    page.on('pageerror', lambda error: errors.append(str(error)))
    page.on('download', lambda file: errors.append(file.suggested_filename))

    def local_only(route):
        if route.request.method == 'GET' and route.request.url.startswith(origin):
            return route.continue_()
        errors.append(route.request.url)
        route.abort()

    page.route('**/*', local_only)
    page.add_init_script("""window.merges=[];
      window.Worker=class extends Worker {
        constructor(url,...args){
          super(url,...args);
          if(new URL(url,location.href).pathname==='/offline-worker.js')
            this.addEventListener('message',({data})=>{if(data.mode==='merge'&&!data.flow)merges.push(data)});
        }
      };""")
    try:
        page.goto(origin)
        at = page.locator
        if not at('#verifyDialog').is_visible():
            at('#openVerify').click()
        at('#vFormat').select_option('merge')
        profile = 'asm,ltm' if width == 320 else 'apm,ltm'
        at('#vLabBaseline > summary').click()
        at('#vLabProfile').select_option(profile)
        at('#vUseLab').click()
        panel, items, editor = at('#vFirewallVisibility'), at('#vItems'), at('#vMerge')
        button = panel.get_by_role('button', name='Open request trace', exact=True)

        def blocked(change):
            expect(editor).to_have_value(change)
            expect(at('#vState')).to_have_text('Change blocked')
            expect(at('#vTx')).to_have_text('REVIEW')
            expect(at('#vRisk')).to_have_text('BLOCK')
            expect(at('#vBack')).to_have_text('Blocked')
            expect(at('#vNative')).to_have_text('Not run')
            expect(at('#vScript')).to_be_empty()
            for control in ('#vSend', '#vSaveUndo', '#vDownloadConf'):
                expect(at(control)).to_be_disabled()

        def check(change, mode=None, recorded=True):
            at('[data-v=vConfig]').click()
            editor.fill(change)
            expect(items).to_be_empty()
            expect(panel).to_have_count(0)
            at('#vRun').click()
            expect(at('#vReview')).to_be_visible()
            expect(at('#vRun')).to_be_enabled()
            expect(items).not_to_contain_text('Verification stopped')
            tx, = page.evaluate('merges.splice(0)')
            report = tx['change_report']
            assert report['sha256']['proposal'] == digest(change)
            assert tx['strict'] and not tx['native_verified']
            factors = [f for f in report['factors'] if f['code'] in LABELS]
            if not mode:
                if change == data['rejected']:
                    # A failed reference can still carry an advisory on
                    # requested mode. It cannot qualify a listener trace.
                    assert tx['status'] == 'FAIL' and report['decision'] == 'BLOCK'
                    assert not tx['rollback_gate']['verified']
                    expect(at('#vBack')).to_have_text('Blocked')
                else:
                    assert not factors, factors
                expect(panel).to_have_count(0)
                return
            risk, = factors
            assert risk['code'] == mode and risk['points'] == 30
            expect(panel).to_be_visible()
            expect(panel).to_contain_text(LABELS[mode])
            expect(panel).to_contain_text(risk['reason'])
            expect(panel).to_contain_text('TMM enforcement and traffic delivery remain unverified')
            shown = items.inner_text()
            assert shown.count(mode) == 1 and shown.index(mode) < shown.index('Modeled object count')
            if recorded:
                expect(panel).to_contain_text('The lab merge validated configuration only')
                expect(items).to_contain_text('Accepted by the lab VE')
            else:
                expect(panel).to_contain_text('Offline model only')
                expect(items).not_to_contain_text('Accepted by the lab VE')
                expect(at('#vPairedHold')).to_have_count(0)
            if mode == DETACHED:
                expect(button).to_have_count(0)
            else:
                expect(button).to_be_visible()
                expect(at('#vFlow > summary')).to_have_text('Trace a request offline')
            assert panel.evaluate('el=>el.scrollWidth<=el.clientWidth+1')
            blocked(change)

        for key, mode in [('first', ENFORCED), ('second', STAGED), ('detached', DETACHED),
                          ('rule', DETACHED), ('unrelated', DETACHED)]:
            check(data[key], mode)
        for key, mode in [('enforced', ENFORCED), ('staged', STAGED), ('both', BOTH)]:
            change = data[key]
            check(change, mode)
            editor.evaluate("el=>el.value+=' '")
            button.click()
            expect(at('#vFlow')).not_to_have_attribute('open', '')
            editor.evaluate('el=>el.value=el.value.slice(0,-1)')
            button.click()
            expect(at('#vFlow')).to_have_attribute('open', '')
            source = at('#vFlowSource')
            expect(source).to_have_value('192.0.2.8')
            if mode != BOTH:
                source.fill('192.0.2.9')
            at('#vFlowRun').click()
            after = at('#vFlowAfter')
            expect(after).to_contain_text('Live enforcement and traffic delivery remain unverified.')
            if mode == ENFORCED:
                expect(after).to_contain_text('Enforced rule specifies drop')
                expect(after.locator('.flowStaged')).to_have_count(0)
            else:
                expect(after).to_contain_text('Pool · /Common/fw91_pool')
                expect(after.locator('.flowStaged')).to_contain_text('Staged AFM · comparison only')
                expect(after.locator('.flowStaged')).to_contain_text('drop')
                if mode == BOTH:
                    expect(after.locator('.flowEnforced')).to_contain_text('Matched rule · clients · accept')
                else:
                    expect(after.locator('.flowEnforced')).to_have_count(0)
            blocked(change)
        # A configured accept and a matching WAF rule still cannot establish
        # a delivery path through the empty APM policy.
        check(data['access'], ENFORCED)
        button.click()
        at('#vFlowSource').fill('192.0.2.8')
        at('#vFlowDestination').fill('198.51.100.91')
        at('#vFlowPort').fill('443')
        at('#vFlowRun').click()
        after = at('#vFlowAfter')
        expect(after).to_contain_text('Policy routing unresolved')
        expect(after.locator('.flowEnforced')).to_contain_text('qa_allow · accept')
        expect(after.locator('.flowAccess')).to_contain_text('Empty access policy')
        expect(after.locator('.flowAccess')).to_contain_text('Authentication, session state and traffic delivery remain unverified')
        waf = after.locator('.flowWaf')
        expect(waf).to_contain_text('Conditional on access.')
        expect(waf).to_contain_text('ASM policy · /Common/st91_guard')
        expect(waf).to_contain_text('Candidate pool · /Common/st91_pool')
        expect(waf).to_contain_text('No WAF enforcement, HTTP allow or block decision, or traffic delivery was verified.')
        expect(after).not_to_contain_text('Pool · /Common/')
        expect(after).not_to_contain_text('Configured members')
        expect(at('#vFlowStatus')).to_contain_text('Path uncertain')
        blocked(data['access'])
        check(data['both'] + ' ', BOTH, recorded=False)
        check(data['rejected'])
        expect(items).to_contain_text('Rejected by MCPD')
        check(data['other'])
        at('[data-v=vConfig]').click()
        at('#vClear').click()
        at('#vFormat').select_option('merge')
        at('#vFile').set_input_files({'name': 'afm.conf', 'mimeType': 'text/plain', 'buffer': data['base'].encode()})
        expect(at('#vBaseline')).to_contain_text('afm.conf')
        check(data['enforced'])
        expect(items).not_to_contain_text('Accepted by the lab VE')
        expect(at('#vSend')).to_be_disabled()
        assert not errors, errors
        print(width, profile, 'passed AFM visibility, enforcement and staging traces, stale and unrelated controls', flush=True)
    finally:
        page.close()


if __name__ == '__main__':
    with sync_playwright() as p:
        chrome = p.chromium.launch(executable_path=os.environ['BROWSER'])
        if sys.argv[1:] == ['--installed']:
            exercise(chrome, 'http://127.0.0.1:8081', 320)
            exercise(chrome, 'http://localhost:8080', 1280)
        else:
            with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server:
                Thread(target=server.serve_forever, daemon=True).start()
                try:
                    for size in (320, 1280):
                        exercise(chrome, f'http://127.0.0.1:{server.server_port}', size)
                finally:
                    server.shutdown()
        chrome.close()
