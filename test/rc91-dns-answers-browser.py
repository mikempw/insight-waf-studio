"""A recorded GTM merge and an offline inverse cannot prove a DNS response."""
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
EMPTY, FALLBACK = 'DNS_EMPTY_ANSWER', 'DNS_FALLBACK_ONLY'


@lru_cache(maxsize=1)
def examples():
    return json.loads(subprocess.check_output(['node', '--input-type=module', '-e', """
      import assert from 'node:assert/strict';
      import {prepareFull,selectCases} from './test/ve-corpus.mjs';
      import {readReceipt} from './scripts/rc91-review-baseline.mjs';
      import {modeledBaseline} from './public/merge-generator.mjs';
      await prepareFull();
      function sample(part,index,outcome='ACCEPTED'){
        const receipt=readReceipt(part);
        assert.ok(receipt.validationOnly&&receipt.unchanged&&!receipt.deploymentEnabled);
        assert.deepEqual(receipt.reports.map(r=>r[index][1]),[outcome,outcome]);
        return selectCases('rc88-full-asm-'+part)[index].text;
      }
      process.stdout.write(JSON.stringify({
        empty:sample(1,9),mx:sample(1,30),fallback:sample(0,29),ipv6:sample(1,52),
        missing:sample(1,15,'MCPD_REJECTED'),pool:sample(5,90),site:sample('sites',0),
        base:'#TMSH-VERSION: 17.5.1.6\\n'+modeledBaseline('asm,gtm,ltm')
      }));
    """], cwd=TEST.parent))


def exercise(browser, origin, width):
    origin = origin.rstrip('/') + '/'
    data = examples()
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
            this.addEventListener('message',({data})=>{if(data.mode==='merge')merges.push(data)});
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
        panel, items, editor = at('#vDnsAnswers'), at('#vItems'), at('#vMerge')

        def check(change, code=None, recorded=True, imported=False):
            at('[data-v=vConfig]').click()
            editor.fill(change)
            expect(panel).to_have_count(0)
            expect(items).to_be_empty()
            at('#vRun').click()
            expect(at('#vReview')).to_be_visible()
            expect(at('#vRun')).to_be_enabled()
            expect(items).not_to_contain_text('Verification stopped')
            expect(editor).to_have_value(change)
            tx, = page.evaluate('merges.splice(0)')
            report = tx['change_report']
            assert report['sha256']['proposal'] == digest(change)
            assert tx['strict'] and not tx['native_verified']
            expect(at('#vNative')).to_have_text('Not run')
            expect(at('#vSend')).to_be_disabled()
            dns = [f for f in report['factors'] if f['code'] in (EMPTY, FALLBACK)]
            if not code:
                assert not dns, dns
                expect(panel).to_have_count(0)
                return
            risk, = dns
            assert risk['code'] == code
            expect(panel).to_be_visible()
            expect(panel).to_contain_text(risk['reason'])
            expect(panel).to_contain_text('TMM responses and failover remain unverified')
            expect(panel).to_contain_text('No DNS query was sent')
            expect(panel).to_contain_text('monitored members' if code == FALLBACK else 'over UDP and TCP')
            expect(panel).not_to_contain_text(EMPTY if code == FALLBACK else FALLBACK)
            shown = items.inner_text()
            assert shown.count(code) == 1 and shown.index(code) < shown.index('Modeled object count')
            assert panel.evaluate('el=>el.scrollWidth<=el.clientWidth+1')
            if recorded:
                wide = next(s.split(' {')[0] for s in change.splitlines() if s.startswith('gtm wideip '))
                expect(panel).to_contain_text(wide)
                expect(panel).to_contain_text('The lab merge validated configuration only')
                expect(items).to_contain_text('Accepted by the lab VE')
                if not imported:
                    expect(at('#vDnsVisibility')).to_contain_text('GTM readback unavailable')
                    expect(at('#vDnsVisibility')).to_contain_text(wide.split(' /')[0])
            else:
                expect(panel).to_contain_text('Offline model only')
                expect(items).not_to_contain_text('Accepted by the lab VE')
                expect(at('#vPairedHold')).to_have_count(0)
                expect(at('#vDnsVisibility')).to_have_count(0)
            if imported:
                assert report['sha256']['baseline'] == digest(data['base'])
                assert tx['status'] == 'PASS' and tx['rollback_gate']['verified']
                expect(at('#vBack')).to_have_text('Verified')
                expect(at('#vRisk')).to_have_text(report['decision'])
            else:
                expect(at('#vState')).to_have_text('Change blocked')
                expect(at('#vTx')).to_have_text('REVIEW')
                expect(at('#vBack')).to_have_text('Blocked')
                expect(at('#vRisk')).to_have_text('BLOCK')
                expect(at('#vScript')).to_be_empty()
                expect(at('#vSaveUndo')).to_be_disabled()
            expect(at('#vDownloadConf')).to_be_disabled()

        for name, code in [('empty', EMPTY), ('fallback', FALLBACK), ('mx', EMPTY), ('ipv6', FALLBACK)]:
            check(data[name], code)
        check(data['ipv6'] + ' ', FALLBACK, recorded=False)
        check(data['missing'])
        expect(items).to_contain_text('Rejected by MCPD')
        check(data['pool'])
        check(data['site'])
        at('[data-v=vConfig]').click()
        at('#vClear').click()
        at('#vFormat').select_option('merge')
        at('#vFile').set_input_files({'name': 'gtm.conf', 'mimeType': 'text/plain', 'buffer': data['base'].encode()})
        expect(at('#vBaseline')).to_contain_text('gtm.conf')
        check(data['empty'], EMPTY, recorded=False, imported=True)
        check(data['ipv6'], FALLBACK, recorded=False, imported=True)
        assert not errors, errors
        print(width, profile, 'passed DNS answer risks, controls, edits and imported GTM inventory', flush=True)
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
