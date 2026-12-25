"""Run the 61 existing access services with supplemental inventory in offline Chrome."""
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


@lru_cache(maxsize=1)
def services():
    # The paired records identify the original declarations only. Each test
    # below imports a separate synthetic baseline, with no VE lookup.
    rows = json.loads(subprocess.check_output(['node', '--input-type=module', '-e', """
      import assert from 'node:assert/strict';
      import {createHash} from 'node:crypto';
      import {prepareFull,selectCases} from './test/ve-corpus.mjs';
      import {readObservation} from './scripts/rc91-matrix.mjs';
      import {modeledBaseline} from './public/merge-generator.mjs';
      await prepareFull();
      const hash=s=>createHash('sha256').update(s).digest('hex');
      const ordinary=[12,14,20,22,28,30,44,46,52,54,60,62];
      const families={stacks:ordinary,transport:ordinary,
        contexts:[42,47,49,54,70,75,77,82,98,103,105,110,154,159,161,166,182,187,189,194,210,215,217,222],
        explicit:[4,6,8,10,12,14,20,22,24,26,28,30],constraints:[10]};
      const examples=[];
      for(const [part,ids] of Object.entries(families)){
        const all=selectCases('rc88-full-asm-'+part),receipt=await readObservation(part);
        assert.equal(receipt.inputs,hash(JSON.stringify(all.map(r=>hash(r.text)))));
        assert.deepEqual(receipt.profiles.map(p=>p.modules),['asm,ltm','apm,ltm']);
        assert.deepEqual([receipt.validationOnly,receipt.unchanged,receipt.deploymentEnabled],[true,true,false]);
        for(const index of ids){
          assert.deepEqual(receipt.reports.map(r=>r[index][1]),['ACCEPTED','ACCEPTED']);
          const {text}=all[index];
          const modules=['apm','asm','ltm'];
          if(text.includes('security firewall policy '))modules.push('afm');
          if(text.includes('gtm wideip a '))modules.push('gtm');
          assert.ok(modules.length>3&&text.includes('apm profile access '));
          examples.push({part,index,text,base:'#TMSH-VERSION: 17.5.1.6\\n'+modeledBaseline(modules.join(','))});
        }
      }
      process.stdout.write(JSON.stringify(examples));
    """], cwd=TEST.parent))
    assert len(rows) == len({row['text'] for row in rows}) == 61
    return rows


def exercise(browser, origin, width):
    origin = origin.rstrip('/') + '/'
    page = browser.new_page(viewport={'width': width, 'height': 880}, service_workers='block')
    page.set_default_timeout(10000)
    errors = []
    page.on('pageerror', lambda e: errors.append(str(e)))
    page.on('download', lambda f: errors.append(f.suggested_filename))

    def local_only(route):
        if route.request.method == 'GET' and route.request.url.startswith(origin):
            return route.continue_()
        errors.append(route.request.url)
        route.abort()

    page.route('**/*', local_only)
    # Observe the actual strict worker reply for each imported file. Neither
    # the worker nor the advisory is supplied with a synthetic response.
    page.add_init_script("""window.checked=[];
      window.Worker=class extends Worker {
        constructor(url,...args){
          super(url,...args);
          if(new URL(url,location.href).pathname==='/offline-worker.js'){
            this.addEventListener('message',({data})=>{
              if(data.mode==='merge')checked.push(data);
            });
          }
        }
      }""")
    page.goto(origin)
    at = page.locator
    if not at('#verifyDialog').is_visible():
        at('#openVerify').click()
    at('#vFormat').select_option('merge')
    items, editor = at('#vItems'), at('#vMerge')
    current = None

    def verify(label, base, text, missing=None):
        nonlocal current
        at('[data-v=vConfig]').click()
        if base != current:
            name = label + '.conf'
            at('#vFile').set_input_files({'name': name, 'mimeType': 'text/plain', 'buffer': base.encode()})
            expect(at('#vBaseline')).to_contain_text(name)
            current = base
        editor.fill(text)
        expect(items).to_be_empty()
        expect(at('#vScript')).to_be_empty()
        at('#vRun').click()
        expect(at('#vReview')).to_be_visible()
        expect(at('#vRun')).to_be_enabled()
        assert 'Verification stopped' not in items.inner_text(), (label, items.inner_text())
        expect(at('#vState')).to_have_text('Change blocked')
        expect(at('#vNative')).to_have_text('Not run')
        # A separate forward rejection forecast can replace the risk label.
        if missing and at('#vTx').text_content() == 'Rejection risk':
            expect(at('#vRisk')).to_have_text('Blocked')
        else:
            expect(at('#vRisk')).to_have_text('BLOCK')
        expect(editor).to_have_value(text)
        for control in ('vSend', 'vSaveUndo', 'vDownloadConf'):
            expect(at('#' + control)).to_be_disabled()
        shown = items.inner_text()
        for claim in ('Accepted by the lab VE', 'Recorded appliance result', 'Rehearse rollback offline',
                      'Both lab VEs accepted', 'Verification stopped'):
            assert claim not in shown, (label, claim)
        assert items.evaluate('el=>el.scrollWidth<=el.clientWidth+1'), label
        replies = page.evaluate('checked.splice(0)')
        assert len(replies) == 1, label
        tx = replies[0]
        report = tx['change_report']
        assert tx['strict'] and not tx['native_verified'] and report['decision'] == 'BLOCK', label
        assert report['sha256']['baseline'] == digest(base) and report['sha256']['proposal'] == digest(text), label
        if missing:
            assert tx['status'] in ('FAIL', 'REVIEW') and not tx['rollback_gate']['verified'], label
            assert missing in {f['code'] for f in tx['findings']} and missing in shown, (label, shown)
            assert 'Modeled removal only' not in shown, label
            expect(at('#vBack')).to_have_text('Blocked')
            expect(at('#vScript')).to_be_empty()
            return
        assert tx['status'] == 'PASS' and tx['rollback_gate']['verified'], (label, tx['findings'])
        assert tx['generated_rollback']['matches_baseline'] and not tx['generated_rollback']['native_verified']
        expect(at('#vTx')).to_have_text('PASS')
        expect(at('#vBack')).to_have_text('Verified')
        for code in ('ACCESS_PROFILE_REVIEW', 'ACCESS_DEPENDENCIES'):
            assert any(f['code'] == code and f['points'] == 80 for f in report['factors']), (label, report['factors'])
            assert code in shown, label
        assert 'Modeled removal only' in shown and 'Check the modeled baseline' not in shown, label
        assert ('Check the WAF attachment' in shown) == ('asm policy ' in text), label
        unbound = '/Common/websecurity ' in text and 'asm policy ' not in text
        assert ('Web Security has no attached WAF policy' in shown) == unbound, label
        dependency = next(f['reason'] for f in report['factors'] if f['code'] == 'ACCESS_DEPENDENCIES')
        assert dependency in shown and 'under traffic' in dependency, label
        assert ('firewall' in dependency) == ('security firewall policy ' in text), label
        assert ('DNS' in dependency) == ('gtm wideip a ' in text), label
        script = at('#vScript').text_content()
        assert script == tx['generated_rollback']['script']
        steps = script.splitlines()
        assert sorted(steps) == sorted('delete ' + c['object'] for c in tx['changes']), label

        def position(kind):
            return next(i for i, step in enumerate(steps) if step.startswith('delete ' + kind + ' '))

        assert position('ltm virtual') < position('apm profile access') < position('apm policy access-policy')
        if 'security firewall policy ' in text:
            assert position('ltm virtual') < position('security firewall policy')
        if 'gtm wideip a ' in text:
            assert position('gtm wideip a') < position('gtm pool a')
        if 'asm policy ' in text:
            assert position('ltm virtual') < position('ltm policy') < position('asm policy')

    try:
        # Distribute the 60 variants across widths. Exercise the fully linked
        # service and all four broken dependencies at each width.
        rows = services()
        selected = [r for i, r in enumerate(rows[:-1]) if (i + i // 2) % 2 == (width >= 600)]
        assert len(selected) == 30
        for row in sorted(selected, key=lambda r: r['base']):
            verify(row['part'] + str(row['index']), row['base'], row['text'])
        full = rows[-1]
        base, text = full['base'], full['text']
        verify('constraints10', base, text)
        for needle, code in [('access-policy /Common/edge91_ap log-settings', 'ACCESS_POLICY_REFERENCE'),
                             ('fw-enforced-policy /Common/edge91_edge', 'AFM_POLICY_REFERENCE'),
                             ('pools { /Common/edge91_dnspool', 'WIDEIP_POOL_REFERENCE'),
                             ('asm enable policy /Common/edge91_guard', 'ASM_ACTION_REFERENCE')]:
            assert text.count(needle) == 1
            broken = text.replace(needle, needle.replace('edge91_', 'missing_'))
            verify(code, base, broken, code)
        limited = base.replace('sys provision afm { level nominal }\n', '').replace('sys provision gtm { level nominal }\n', '')
        verify('incomplete', limited, text, 'DNS_SCOPE')
        assert not errors, errors
        print(width, 'passed 31 blocked access services, missing provisioning and four broken references', flush=True)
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
            for width in (320, 1280):
                exercise(browser, f'http://127.0.0.1:{server.server_port}', width)
            browser.close()
        finally:
            server.shutdown()
