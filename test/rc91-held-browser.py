"""Exact paired acceptance explains a strict hold without clearing it."""
import json
import os
import subprocess
import sys
from http.server import ThreadingHTTPServer
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

Assets = run_path(str(Path(__file__).with_name('rc88-generator-browser.py')))['Assets']


def exercise(browser, origin, width):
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
    try:
        page.goto(origin)
        at = page.locator
        if not at('#verifyDialog').is_visible():
            at('#openVerify').click()
        at('#vFormat').select_option('merge')
        data = page.evaluate("""async () => {
          const {bindingsExamples}=await import('./rc91-bindings-examples.mjs');
          const {httpchainsExamples}=await import('./rc91-httpchains-examples.mjs');
          const {modeledBaseline}=await import('./merge-generator.mjs');
          const service=group=>httpchainsExamples().find(r=>r.id===group+'-plain-configured').text;
          const bindings=bindingsExamples();
          return {bad:bindings[2].text,rejected:bindings[1].text,good:bindings[0].text,
            access:service('access'),waf:service('waf'),both:service('combined'),base:modeledBaseline('asm,ltm')};
        }""")
        panel, editor = at('#vPairedHold'), at('#vMerge')
        items = at('#vItems')

        def lab(profile):
            at('[data-v=vConfig]').click()
            at('#vClear').click()
            at('#vFormat').select_option('merge')
            if not at('#vLabBaseline').evaluate('el=>el.open'):
                at('#vLabBaseline > summary').click()
            at('#vLabProfile').select_option(profile)
            at('#vUseLab').click()
            expect(panel).to_have_count(0)

        def verify(text, held=True):
            at('[data-v=vConfig]').click()
            editor.fill(text)
            expect(panel).to_have_count(0)
            at('#vRun').click()
            expect(at('#vReview')).to_be_visible()
            expect(at('#vRun')).to_be_enabled()
            expect(items).not_to_contain_text('Verification stopped')
            expect(editor).to_have_value(text)
            if not held:
                expect(panel).to_have_count(0)
                return
            expect(items).to_contain_text('Accepted by the lab VE')
            expect(panel).to_be_visible()
            expect(panel).to_contain_text('MCPD accepted this proposal on both lab VEs for validation only')
            expect(panel).to_contain_text('Deployment stays blocked')
            assert items.inner_text().index('Rollback still required') < items.inner_text().index('Modeled object count')
            expect(panel.locator('details')).not_to_have_attribute('open', '')
            panel.locator('summary').click()
            expect(panel).to_contain_text('No live recovery or traffic was tested')
            expect(panel.locator('button,a,textarea,pre')).to_have_count(0)
            assert panel.evaluate('el=>el.scrollWidth<=el.clientWidth+1')
            expect(at('#vState')).to_have_text('Change blocked')
            expect(at('#vTx')).to_have_text('REVIEW')
            expect(at('#vRisk')).to_have_text('BLOCK')
            expect(at('#vBack')).to_have_text('Blocked')
            expect(at('#vNative')).to_have_text('Not run')
            expect(at('#vScript')).to_be_empty()
            for control in ('#vSend', '#vDownloadConf', '#vSaveUndo'):
                expect(at(control)).to_be_disabled()

        for profile, name, peer, selected_pass, peer_pass in (
                ('asm,ltm', 'ASM + LTM', 'APM + LTM', 'waf', 'access'),
                ('apm,ltm', 'APM + LTM', 'ASM + LTM', 'access', 'waf')):
            lab(profile)
            verify(data['bad'])
            line = next(i for i, s in enumerate(data['bad'].splitlines(), 1) if 'bind91_filter_absent' in s)
            expect(panel).to_contain_text(f'ltm virtual /Common/bind91_listener_udp · line {line} · AFM_POLICY_REFERENCE')
            expect(panel).to_contain_text('Check the partition and include the required policy')
            expect(panel).to_contain_text(name + ' (selected) · REVIEW · Rollback blocked')
            expect(panel).to_contain_text(peer + ' · REVIEW · Rollback blocked')
            expect(panel.locator('details')).to_contain_text('Both profiles')
            expect(panel.locator('details')).to_contain_text('AFM_POLICY_REFERENCE')
            verify(data['good'])
            expect(panel).not_to_contain_text('AFM_POLICY_REFERENCE')
            verify(data['both'])
            expect(panel).to_contain_text('Both profiles · ACCESS_PROFILE_REVIEW, WAF_ATTACHMENT_SCOPE')
            expect(panel.locator('details p').filter(has_text='ASM + LTM')).to_contain_text('Only on this profile · APM_BASELINE')
            expect(panel.locator('details p').filter(has_text='APM + LTM')).not_to_contain_text('APM_BASELINE')
            verify(data[peer_pass])
            expect(panel).to_contain_text(peer + ' · PASS · Modeled rollback only')
            expect(panel).to_contain_text('A result on another profile cannot clear this hold')
            verify(data[selected_pass], False)
            expect(at('#vTx')).to_have_text('PASS')
            verify(data['rejected'], False)
            expect(items).to_contain_text('Rejected by MCPD')
            verify(data['bad'])
            verify(data['bad'] + ' ', False)
            expect(items).not_to_contain_text('Accepted by the lab VE')

        samples = json.loads(subprocess.check_output(['node', '--input-type=module', '-e', """
          import {prepareFull, selectCases} from './test/ve-corpus.mjs';
          await prepareFull();
          const rows=[[2,32],[2,34],[2,106],[3,232],[3,250],[5,102]];
          console.log(JSON.stringify(rows.map(([n,i])=>selectCases('rc88-full-asm-cover'+n)[i].text)));
        """], cwd=Path(__file__).resolve().parent.parent))
        groups = ['AFM + CGNAT', 'AFM + PEM', 'CGNAT + PEM'] * 2
        assert len(samples) == len(set(samples)) == len(groups)
        for sample, peer in zip(samples, groups):
            lab('apm,ltm')
            verify(sample)
            capacity = at('#vModuleCheck')
            expect(capacity).to_contain_text('01071008:3')
            expect(capacity).to_contain_text('All 12 resource checks passed after resizing /appdata')
            expect(capacity).to_contain_text('accepted and discarded all 12 requests')
            expect(capacity).to_contain_text('32 GiB /appdata')
            expect(capacity).to_contain_text('32,254 whole MiB')
            expect(capacity).to_contain_text('25,115 MB')
            expect(capacity).to_contain_text('113 GiB')
            expect(capacity).to_contain_text('114 GiB')
            expect(capacity).to_contain_text('temporary 124 GiB copy')
            expect(capacity).to_contain_text('28,138 MB')
            expect(capacity).to_contain_text('Check /appdata capacity before provisioning')
            expect(capacity).to_contain_text('25,717,852 KiB')
            expect(capacity).to_contain_text('40,156 MiB unallocated')
            expect(capacity).to_contain_text('repeat the module dry run')
            expect(capacity).to_contain_text('even with APM removed from the dry run')
            expect(capacity).to_contain_text('No module was enabled or disabled')
            expect(capacity).to_contain_text('3,023 MB short')
            expect(capacity).to_contain_text('Compare the ASM + LTM lab')
            expect(capacity).to_contain_text(peer + ' resource request')
            lab('asm,ltm')
            verify(sample)
            expect(capacity).to_contain_text('discarded')
            expect(capacity).to_contain_text(peer)
            expect(capacity).not_to_contain_text('01071008:3')
            expect(capacity).not_to_contain_text('All 12 resource checks passed')
            expect(capacity).not_to_contain_text('Compare the ASM + LTM lab')
            expect(capacity).not_to_contain_text('temporary 124 GiB copy')
            expect(capacity).not_to_contain_text('/appdata')
            verify(sample + ' ', False)
            expect(capacity).to_have_count(0)

        verify('ltm profile client-ssl /Common/qa_check { defaults-from /Common/clientssl '
               'cert-key-chain { example { cert /Common/demo.crt key none } } }\n', False)
        expect(items).to_contain_text('Check the certificate and key')
        expect(items).to_contain_text('01070313:3')
        expect(items).to_contain_text('Keep private keys and passphrases out of Studio')
        expect(at('#vBack')).to_have_text('Blocked')
        lab('asm,ltm')

        # A file is never a selected lab profile, even with the same bytes.
        at('[data-v=vConfig]').click()
        at('#vClear').click()
        at('#vFormat').select_option('merge')
        at('#vFile').set_input_files({'name': 'import.conf', 'mimeType': 'text/plain', 'buffer': data['base'].encode()})
        expect(at('#vBaseline')).to_contain_text('import.conf')
        verify(data['bad'], False)
        expect(items).not_to_contain_text('Accepted by the lab VE')
        expect(at('#vBack')).to_have_text('Blocked')
        assert not errors, errors
        print(width, 'passed paired holds, split outcomes, rejected, edited and imported controls', flush=True)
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
