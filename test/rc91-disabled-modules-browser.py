"""Changing imported provisioning must invalidate the old rollback in Chrome."""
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
def cases():
    # Both lab VEs accepted the original declarations. The three inventories
    # below are synthetic and must never inherit the recorded lab verdict.
    return json.loads(subprocess.check_output(['node', '--input-type=module', '-e', r"""
      import assert from 'node:assert/strict';
      import {createHash} from 'node:crypto';
      import {modeledBaseline} from './public/merge-generator.mjs';
      import {readReceipt} from './scripts/rc91-review-baseline.mjs';
      import {prepareFull,selectCases} from './test/ve-corpus.mjs';
      await prepareFull();
      const sha=s=>createHash('sha256').update(s).digest('hex');
      const selected=[[0,29,'gtm'],['contexts',61,'gtm'],['contexts',33,'afm']];
      process.stdout.write(JSON.stringify(selected.map(([part,i,module])=>{
        const rows=selectCases('rc88-full-asm-'+part),r=readReceipt(part);
        assert.equal(r.inputs,sha(JSON.stringify(rows.map(row=>sha(row.text)))));
        assert.deepEqual([r.validationOnly,r.unchanged,r.rollbackVerified],[true,true,false]);
        assert.deepEqual(r.reports.map(side=>side[i]),[[0,'ACCEPTED'],[0,'ACCEPTED']]);
        const text=rows[i].text;
        assert.equal(text.includes('/Common/websecurity '),part==='contexts');
        const base='#TMSH-VERSION: 17.5.1.6\n'+modeledBaseline(module+',asm,ltm');
        return {id:part+'-'+i,text,base};
      })));
    """], cwd=TEST.parent))


def exercise(browser, origin, width):
    page = browser.new_page(viewport={'width': width, 'height': 860}, service_workers='block')
    page.set_default_timeout(10000)
    errors = []
    page.on('pageerror', lambda err: errors.append(str(err)))
    page.on('download', lambda _: errors.append('Unexpected download'))

    def local_only(route):
        if route.request.method == 'GET' and route.request.url.startswith(origin + '/'):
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
    page.goto(origin + '/')
    at = page.locator
    if not at('#verifyDialog').is_visible():
        at('#openVerify').click()
    at('#vFormat').select_option('merge')
    config, editor, items = at('[data-v=vConfig]'), at('#vMerge'), at('#vItems')

    def cleared():
        expect(items).to_be_empty()
        expect(at('#vScript')).to_be_empty()
        expect(at('#vBack')).to_have_text('Required')
        for button in ('#vSaveUndo', '#vDownloadConf', '#vSend'):
            expect(at(button)).to_be_disabled()

    def verify(row, module):
        base, proposal = row['base'], row['text']
        if module:
            base = base.replace(f'{module} {{ level nominal }}', f'{module} {{ level none }}')
            assert base != row['base']
        name = row['id'] + '-' + (module or 'nominal') + '.conf'
        config.click()
        at('#vFile').set_input_files({'name': name, 'mimeType': 'text/plain', 'buffer': base.encode()})
        expect(at('#vBaseline')).to_contain_text(name)
        expect(editor).to_have_value(proposal)
        cleared()
        at('#vRun').click()
        expect(at('#vReview')).to_be_visible()
        expect(at('#vRun')).to_be_enabled()
        expect(at('#vNative')).to_have_text('Not run')
        expect(items).not_to_contain_text('Accepted by the lab VE')
        tx, = page.evaluate('merges.splice(0)')
        report = tx['change_report']
        assert tx['strict'] and not tx['native_verified']
        assert report['sha256']['baseline'] == digest(base)
        assert report['sha256']['proposal'] == digest(proposal)
        flags = [f for f in tx['findings'] if f['code'] == 'MODULE_DISABLED']
        if module == 'ltm' or module == 'asm' and '/Common/websecurity ' in proposal:
            assert flags and tx['status'] == 'REVIEW', (name, tx['status'], tx['findings'])
            assert report['decision'] == 'BLOCK' and not tx['rollback_gate']['verified']
            expect(items).to_contain_text('MODULE_DISABLED')
            expect(at('#vTx')).to_have_text('REVIEW')
            expect(at('#vState')).to_have_text('Change blocked')
            expect(at('#vBack')).to_have_text('Blocked')
            expect(at('#vScript')).to_be_empty()
            for button in ('#vSaveUndo', '#vDownloadConf', '#vSend'):
                expect(at(button)).to_be_disabled()
        else:
            assert not flags and tx['status'] == 'PASS' and tx['rollback_gate']['verified'], name
            expect(at('#vTx')).to_have_text('PASS')
            expect(at('#vBack')).to_have_text('Verified')
            expect(at('#vSaveUndo')).to_be_enabled()
            expect(at('#vScript')).to_contain_text('delete ltm virtual ')
            assert at('#vScript').text_content() == tx['generated_rollback']['script']

    try:
        for row in cases():
            config.click()
            editor.fill(row['text'])
            cleared()
            # ASM disabled should leave the DNS-only example unaffected.
            for module in (None, 'ltm', None, 'asm', None):
                verify(row, module)
        config.click()
        editor.fill('')
        cleared()
        assert not errors, errors
        print(width, 'passed five disabled LTM and ASM checks, baseline changes and stale rollback controls', flush=True)
    finally:
        page.close()


if __name__ == '__main__':
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=os.environ['BROWSER'])
        if sys.argv[1:] == ['--installed']:
            exercise(browser, 'http://127.0.0.1:8081', 320)
            exercise(browser, 'http://localhost:8080', 1280)
        else:
            with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server:
                Thread(target=server.serve_forever, daemon=True).start()
                try:
                    for width in (320, 1280):
                        exercise(browser, f'http://127.0.0.1:{server.server_port}', width)
                finally:
                    server.shutdown()
        browser.close()
