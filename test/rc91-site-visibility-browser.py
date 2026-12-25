"""Chrome coverage of modeled DNS / firewall service removal on an imported inventory."""
from functools import lru_cache
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
from runpy import run_path
import subprocess
import sys
from threading import Thread

from playwright.sync_api import expect, sync_playwright

TEST = Path(__file__).resolve().parent
fixture = run_path(str(TEST / 'rc91-component-browser.py'))
Assets, digest = fixture['Assets'], fixture['digest']
HEADING = 'Site removal modeled · Deployment blocked'


@lru_cache(maxsize=1)
def services():
    # Validate the archived input selection, keeping the additional nominal
    # inventory separate from the two original VE observations.
    return json.loads(subprocess.check_output(['node', '--input-type=module', '-e', """
      import assert from 'node:assert/strict';
      import {createHash} from 'node:crypto';
      import {prepareFull,selectCases} from './test/ve-corpus.mjs';
      import {readObservation} from './scripts/rc91-matrix.mjs';
      import {modeledBaseline} from './public/merge-generator.mjs';
      const hash=s=>createHash('sha256').update(s).digest('hex');
      const eligible={
        edge:[0,1,2,3,4,5,6,7,13,16,21,23,24,25,26,27,28,29,30,36,39,44,46,47,48,49,50,51,52,53,59,62,67,69,70,71],
        private:[0,1,2,5,6,7,8,11,13,17,18,19,22,23,24,25,28,30,34,35,36,39,40,41,42,45,47],
        bindings:[0,10,16,22,28]
      };
      await prepareFull();
      const positive=[],missing=[];
      for(const [part,ids] of Object.entries(eligible)){
        const rows=selectCases('rc88-full-asm-'+part),receipt=await readObservation(part);
        assert.equal(receipt.inputs,hash(JSON.stringify(rows.map(r=>hash(r.text)))));
        assert.deepEqual(receipt.profiles.map(p=>p.modules),['asm,ltm','apm,ltm']);
        assert.deepEqual([receipt.validationOnly,receipt.unchanged,receipt.rollbackVerified,receipt.deploymentEnabled],
          [true,true,false,false]);
        for(const {text,index} of rows){
          const row={id:part+'/'+index,text};
          if(ids.includes(index)){
            assert.deepEqual(receipt.reports.map(r=>r[index][1]),['ACCEPTED','ACCEPTED']);
            positive.push(row);
          }else if(part==='bindings'||part==='edge'&&[72,73].includes(index)){
            // Some missing DNS listener references were accepted on both VEs.
            // A recorded forward result must never unlock this inverse.
            missing.push(row);
          }
        }
      }
      assert.equal(positive.length,68);
      assert.equal(missing.length,31);
      const base='#TMSH-VERSION: 17.5.1.6\\n'+modeledBaseline('afm,asm,gtm,ltm');
      const stacks=selectCases('rc88-full-asm-stacks');
      const access=[12,30].map(i=>stacks[i].text);
      process.stdout.write(JSON.stringify({base,positive,missing,access}));
    """], cwd=TEST.parent))


def exercise(browser, origin, width):
    origin = origin.rstrip('/') + '/'
    data = services()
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
    # Inspect real strict responses without replacing the worker's verdicts.
    page.add_init_script("""window.merges=[];
      window.Worker=class extends Worker {
        constructor(url,...args){
          super(url,...args);
          if(new URL(url,location.href).pathname==='/offline-worker.js')
            this.addEventListener('message',({data})=>{if(data.mode==='merge')merges.push(data)});
        }
      };""")
    page.goto(origin)
    at = page.locator
    if not at('#verifyDialog').is_visible():
        at('#openVerify').click()
    at('#vFormat').select_option('merge')
    items, editor = at('#vItems'), at('#vMerge')

    def load(name, baseline):
        at('[data-v=vConfig]').click()
        at('#vFile').set_input_files({'name': name, 'mimeType': 'text/plain', 'buffer': baseline.encode()})
        expect(at('#vBaseline')).to_contain_text(name)
        expect(items).to_be_empty()

    def review(row, baseline, missing=False):
        label, text = row['id'], row['text']
        at('[data-v=vConfig]').click()
        editor.fill(text)
        expect(items).to_be_empty()
        expect(at('#vScript')).to_be_empty()
        at('#vRun').click()
        expect(at('#vReview')).to_be_visible()
        expect(at('#vRun')).to_be_enabled()
        shown = items.inner_text()
        assert 'Verification stopped' not in shown, (label, shown)
        expect(at('#vState')).to_have_text('Change blocked')
        expect(at('#vNative')).to_have_text('Not run')
        expect(editor).to_have_value(text)
        for selector in ('#vSend', '#vSaveUndo', '#vDownloadConf'):
            expect(at(selector)).to_be_disabled()
        for claim in ('Recorded appliance result', 'Accepted by the lab VE', 'Both lab VEs accepted',
                      'Rehearse rollback offline'):
            assert claim not in shown, (label, claim)
        assert items.evaluate('el=>el.scrollWidth<=el.clientWidth+1'), label
        tx, = page.evaluate('merges.splice(0)')
        report = tx['change_report']
        assert tx['strict'] and not tx['native_verified'] and report['decision'] == 'BLOCK', label
        assert report['sha256']['baseline'] == digest(baseline) and report['sha256']['proposal'] == digest(text)
        if missing:
            assert tx['status'] in ('FAIL', 'REVIEW') and not tx['rollback_gate']['verified'], label
            assert HEADING not in shown and 'DNS_FIREWALL_SITE' not in shown, label
            if baseline == data['base']:
                assert any(f['code'] == 'AFM_POLICY_REFERENCE' for f in tx['findings']), label
                assert 'AFM_POLICY_REFERENCE' in shown, label
            expect(at('#vBack')).to_have_text('Blocked')
            expect(at('#vScript')).to_be_empty()
            return

        assert tx['status'] == 'PASS' and tx['rollback_gate']['verified'], (label, tx['findings'])
        expect(at('#vTx')).to_have_text('PASS')
        expect(at('#vBack')).to_have_text('Verified')
        expect(at('#vRisk')).to_have_text('BLOCK')
        assert HEADING in shown and 'No device or traffic was tested.' in shown, (label, shown)
        for code in ('AFM_ATTACHMENT_REVIEW', 'DNS_FIREWALL_SITE'):
            factor, = [f for f in report['factors'] if f['code'] == code]
            assert factor['points'] == 80 and shown.count(code) == 1, (label, code)
            assert shown.index(HEADING) < shown.index(code) < shown.index('Modeled object count')
            assert factor['reason'] in shown, (label, factor)
        site = next(f['reason'] for f in report['factors'] if f['code'] == 'DNS_FIREWALL_SITE')
        assert ('5353' in site) == (':5353 ip-protocol udp' in text), (label, site)
        assert ('8443' in site) == (':8443 ip-protocol tcp' in text), (label, site)
        if '/Common/clientssl ' not in text:
            assert 'no client TLS profile' in site and '443' in site, (label, site)
        elif ':5353 ip-protocol udp' in text:
            assert 'UDP' in site and 'TCP uses port 53' in site, (label, site)
        elif ':8443 ip-protocol tcp' in text:
            assert 'monitors port 443' in site, (label, site)
        elif label == 'bindings/22':
            assert 'different DNS addresses' in site, site
        else:
            assert 'both sites' in site and 'WAF' in site, (label, site)
        inverse = tx['generated_rollback']
        assert inverse['matches_baseline'] and not inverse['native_verified']
        assert at('#vScript').text_content() == inverse['script']
        steps = inverse['script'].splitlines()
        assert sorted(steps) == sorted('delete ' + c['object'] for c in tx['changes']), label

        def ordinal(kind):
            return next(i for i, step in enumerate(steps) if step.startswith('delete ' + kind + ' '))

        assert ordinal('gtm wideip a') < ordinal('gtm pool a') < ordinal('gtm server')
        assert ordinal('ltm policy') < ordinal('asm policy')
        for line in text.splitlines():
            if line.startswith('ltm virtual ') and ' fw-' in line:
                assert steps.index('delete ' + line.split(' {')[0]) < ordinal('security firewall policy')

    def original_reviews(side):
        at('[data-v=vConfig]').click()
        at('#vClear').click()
        at('#vFormat').select_option('merge')
        profile = ('asm,ltm', 'apm,ltm')[side]
        if not at('#vLabBaseline').evaluate('el=>el.open'):
            at('#vLabBaseline > summary').click()
        at('#vLabProfile').select_option(profile)
        at('#vUseLab').click()
        panel = at('#vSyntheticInventory')
        repair = at('#vBindingRepair')
        button = page.get_by_role('button', name='Rehearse rollback offline', exact=True)
        service = next(r['text'] for r in data['positive'] if r['id'] == 'bindings/16')
        absent = next(r['text'] for r in data['missing'] if r['id'] == 'bindings/2')
        corrected = next(r['text'] for r in data['positive'] if r['id'] == 'bindings/0')
        for text in [service, *data['access'], absent]:
            editor.fill(text)
            expect(panel).to_have_count(0)
            expect(repair).to_have_count(0)
            at('#vRun').click()
            expect(items).to_contain_text('Accepted by the lab VE')
            expect(items).to_contain_text('Rollback still required')
            button.click()
            result = button.locator('..').locator(':scope > p').first
            expect(result).not_to_contain_text('Testing the example', timeout=60000)
            expect(result).not_to_contain_text('Rehearsal incomplete')
            expect(button).to_be_disabled()
            if text == absent:
                expect(items).to_contain_text('AFM_POLICY_REFERENCE')
                expect(panel).to_have_count(0)
                expect(repair).to_be_visible()
                repair.locator('summary').click()
                expect(repair).to_contain_text('Your draft is unchanged and remains blocked')
                expect(repair).to_contain_text('Both lab VEs accepted this separate example for validation only')
                expect(repair).to_contain_text('Deployment remains blocked')
                expect(repair).to_contain_text('No live rollback or traffic was tested')
                expect(repair).to_contain_text('AFM_ATTACHMENT_REVIEW')
                expect(repair).to_contain_text('DNS_FIREWALL_SITE')
                binding = repair.locator('strong').first.text_content()
                assert 'bind91_listener_udp' in binding and 'bind91_filter_absent' in binding
                assert binding.endswith('bind91_filter'), binding
                assert repair.locator('pre').text_content() == corrected
                expect(repair.locator('button,textarea,a')).to_have_count(0)
                expect(repair).not_to_contain_text('delete ')
                assert repair.evaluate('el=>el.scrollWidth<=el.clientWidth+1')
            else:
                expect(repair).to_have_count(0)
                expect(panel).to_be_visible()
                panel.locator('summary').click()
                expect(panel).to_contain_text('Synthetic inventory · Deployment blocked')
                expect(panel).to_contain_text('original profiles')
                expect(panel).to_contain_text('no live rollback was performed')
                expect(panel).to_contain_text('targeted the wrong object')
                expect(panel).not_to_contain_text('delete ')
                reasons = panel.locator('p')
                if text == service:
                    expect(reasons.nth(0)).to_contain_text('AFM_ATTACHMENT_REVIEW')
                    expect(reasons.nth(1)).to_contain_text('DNS_FIREWALL_SITE')
                    expect(reasons.nth(1)).to_contain_text('5353')
                    expect(reasons.nth(2)).to_contain_text('both DNS transports')
                    expect(reasons.nth(2)).not_to_contain_text('APM')
                else:
                    expect(reasons.nth(0)).to_contain_text('ACCESS_PROFILE_REVIEW')
                    expect(reasons.nth(1)).to_contain_text('ACCESS_DEPENDENCIES')
                    expect(reasons.nth(2)).to_contain_text('intended access decisions')
                assert panel.evaluate('el=>el.scrollWidth<=el.clientWidth+1')
            expect(at('#vLabProfile')).to_have_value(profile)
            expect(editor).to_have_value(text)
            expect(at('#vState')).to_have_text('Change blocked')
            expect(at('#vTx')).to_have_text('REVIEW')
            expect(at('#vBack')).to_have_text('Blocked')
            expect(at('#vScript')).to_be_empty()
            for control in ('#vSend', '#vDownloadConf', '#vSaveUndo'):
                expect(at(control)).to_be_disabled()
            at('[data-v=vConfig]').click()
        editor.fill(absent + ' ')
        expect(repair).to_have_count(0)
        at('#vRun').click()
        expect(at('#vReview')).to_be_visible()
        expect(items).not_to_contain_text('Accepted by the lab VE')
        expect(button).to_have_count(0)
        expect(repair).to_have_count(0)
        expect(at('#vSaveUndo')).to_be_disabled()

    try:
        side = int(width >= 600)
        selected, broken = data['positive'][side::2], data['missing'][side::2]
        base = data['base']
        load('full.conf', base)
        for row in selected:
            review(row, base)
        for row in broken:
            review(row, base, missing=True)
        for module in ('afm', 'asm', 'gtm'):
            reduced = base.replace(f'sys provision {module} {{ level nominal }}\n', '')
            assert reduced != base
            load(f'without-{module}.conf', reduced)
            review(data['positive'][0], reduced, missing=True)
        original_reviews(side)
        assert not errors, errors
        print(width, 'passed', len(selected), 'site inverses,', len(broken),
              'broken bindings, missing modules and original profile comparisons', flush=True)
    finally:
        page.close()


if __name__ == '__main__':
    if sys.argv[1:] == ['--installed']:
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=os.environ['BROWSER'])
            exercise(browser, 'http://127.0.0.1:8081', 320)
            exercise(browser, 'http://localhost:8080', 1280)
            browser.close()
        sys.exit(0)
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as p:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            browser = p.chromium.launch(executable_path=os.environ['BROWSER'])
            for size in (320, 1280):
                exercise(browser, f'http://127.0.0.1:{server.server_port}', size)
            browser.close()
        finally:
            server.shutdown()
