"""Check the local SSLO omission path without substituting lab evidence or a baseline."""
import json
import os
import sys
from http.server import ThreadingHTTPServer
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

fixture = run_path(str(Path(__file__).with_name('rc91-component-browser.py')))
Assets, digest, SSLO = (fixture[k] for k in ('Assets', 'digest', 'PROVISION'))
FIRST = 'ltm node /Common/web_a { address 192.0.2.12 }\n'
SECOND = 'ltm node /Common/web_b { address 192.0.2.13 }\n'
DNS = 'gtm datacenter /Common/london { }\n'


def exercise(browser, origin, width):
    origin = origin.rstrip('/') + '/'
    page = browser.new_page(viewport={'width': width, 'height': 850}, service_workers='block')
    page.set_default_timeout(10000)
    module = 'asm' if width == 320 else 'apm'
    base = ('#TMSH-VERSION: 17.5.1.6\n'
            'sys global-settings { hostname local.example.invalid }\n'
            f'sys provision {module} {{ level nominal }}\n'
            'sys provision ltm { level nominal }\n')
    current = base + SSLO
    original = FIRST + SSLO + SECOND
    errors, prompts = [], []
    allow = False
    page.on('pageerror', lambda e: errors.append(str(e)))

    def answer(dialog):
        prompts.append((dialog.type, dialog.message))
        dialog.accept() if allow and dialog.type == 'confirm' else dialog.dismiss()

    page.on('dialog', answer)

    def local_only(route):
        if route.request.method == 'GET' and route.request.url.startswith(origin):
            return route.continue_()
        errors.append(route.request.url)
        route.abort()

    page.route('**/*', local_only)
    # Observe the real worker requests. Replacing a draft must clear old results first.
    page.add_init_script("""window.calls=[];
      window.Worker=class extends Worker {
        constructor(url,...opts){
          super(url,...opts);
          this.path=new URL(url,location.href).pathname;
        }
        postMessage(data,...opts){
          if(data.change)calls.push({path:this.path,base:data.base,change:data.change,
            cleared:['vSave','vSaveUndo','vDownloadConf','vSend'].every(id=>document.getElementById(id).disabled)
              && !document.getElementById('vCheckRemaining') && !document.getElementById('vScript').textContent});
          super.postMessage(data,...opts);
        }
      };""")
    page.goto(origin)
    at = page.locator
    if not at('#verifyDialog').is_visible():
        at('#openVerify').click()
    at('#vFormat').select_option('merge')
    config, editor = at('[data-v=vConfig]'), at('#vMerge')
    items, action = at('#vItems'), at('#vCheckRemaining')
    preview = items.get_by_text('Preview remaining changes', exact=True)
    local = page.evaluate('Array.isArray(window.downloads)')

    def load(name, baseline):
        config.click()
        at('#vFile').set_input_files({'name': name, 'mimeType': 'text/plain', 'buffer': baseline.encode()})
        expect(at('#vBaseline')).to_contain_text(name)
        expect(action).to_have_count(0)
        expect(items).to_be_empty()

    def run(proposal):
        config.click()
        editor.fill(proposal)
        expect(at('#vSaveUndo')).to_be_disabled()
        at('#vRun').click()
        expect(at('#vReview')).to_be_visible()
        expect(at('#vRun')).to_be_enabled()
        expect(items).not_to_contain_text('Verification stopped')

    def report(proposal):
        expect(editor).to_have_value(proposal)
        expect(at('#vNative')).to_have_text('Not run')
        expect(at('#vSend')).to_be_disabled()
        expect(at('#vDownloadConf')).to_be_disabled()
        expect(items).not_to_contain_text('Accepted by the lab VE')
        expect(at('#vCheckComponent')).to_have_count(0)
        if local:
            at('#vSave').click()
            saved = page.evaluate('JSON.parse(downloads.pop().body)')
        else:
            with page.expect_download() as saved_file:
                at('#vSave').click()
            download = saved_file.value
            assert download.suggested_filename == 'change-review.json'
            saved = json.loads(download.path().read_text(encoding='utf-8'))
            download.delete()
        assert saved['recordedMerge'] is None and saved['device'] is None and not saved['sendable']
        tx = saved['tx']
        assert tx['mode'] == 'merge' and tx['strict'] and not tx['native_verified']
        hashes = tx['change_report']['sha256']
        assert hashes['proposal'] == digest(proposal) and hashes['baseline'] == digest(current)
        return tx

    def open_preview(proposal, reduced):
        expect(at('#vState')).to_have_text('Change blocked')
        expect(at('#vTx')).to_have_text('REVIEW')
        expect(at('#vSaveUndo')).to_be_disabled()
        before = report(proposal)
        assert before['change_report']['decision'] == 'BLOCK' and not before['rollback_gate']['verified']
        assert any(c['object'] == 'sys provision sslo' and c['action'] == 'unchanged' for c in before['changes'])
        expect(items).to_contain_text('SSLO is already nominal in this file')
        expect(items).to_contain_text('cannot verify provisioning rollback or authorize deployment')
        expect(action).to_be_hidden()
        preview.click()
        expect(action).to_be_visible()
        panel = action.locator('..')
        assert panel.locator('pre').text_content() == reduced
        assert panel.evaluate('el=>el.scrollWidth<=el.clientWidth+1')
        return page.evaluate('calls.length')

    def confirm(accept):
        nonlocal allow
        before = len(prompts)
        allow = accept
        action.click()
        allow = False
        assert len(prompts) == before + 1 and prompts[-1][0] == 'confirm'
        assert 'verify them against the same file' in prompts[-1][1]

    def replace(proposal, reduced):
        start = open_preview(proposal, reduced)
        confirm(True)
        expect(items).to_contain_text('Remaining changes only')
        expect(items).to_contain_text('The original merge stays blocked. No lab evidence or deployment approval applies.')
        expect(at('#vBaseline')).to_contain_text('imported.conf')
        expect(action).to_have_count(0)
        assert at('#vMergeFile').evaluate('el=>!el.files.length')
        after = report(reduced)
        calls = page.evaluate('start=>calls.slice(start)', start)
        assert [c['path'] for c in calls] == ['/offline-worker.js', '/rc88-native-worker.js']
        assert all(c['cleared'] and c['base'] == current and c['change'] == reduced for c in calls)
        assert all(c['object'] != 'sys provision sslo' for c in after['changes'])
        return after

    try:
        load('imported.conf', current)
        run(original)
        start = open_preview(original, FIRST + SECOND)
        confirm(False)
        expect(editor).to_have_value(original)
        expect(action).to_be_visible()
        expect(at('#vState')).to_have_text('Change blocked')
        action.evaluate('el=>{window.oldAction=el}')
        editor.evaluate("el=>{el.value+=' '}")
        page.evaluate('oldAction.click()')
        expect(editor).to_have_value(original + ' ')
        assert len(prompts) == 1
        config.click()
        editor.fill(original + SECOND)
        expect(items).to_be_empty()
        page.evaluate('oldAction.click()')
        expect(editor).to_have_value(original + SECOND)
        assert page.evaluate('calls.length') == start

        # Preserve file identity and object order after editing a loaded proposal.
        at('#vMergeFile').set_input_files({'name': 'proposal.conf', 'mimeType': 'text/plain',
                                            'buffer': original.encode()})
        expect(editor).to_have_value(original)
        at('#vRun').click()
        fresh = replace(original, FIRST + SECOND)
        assert fresh['status'] == 'PASS' and fresh['rollback_gate']['verified']
        assert fresh['generated_rollback']['matches_baseline']
        inverse = fresh['generated_rollback']['script']
        assert set(inverse.splitlines()) == {'delete ltm node /Common/web_a', 'delete ltm node /Common/web_b'}
        expect(at('#vSaveUndo')).to_be_enabled()

        run(FIRST + SSLO + DNS)
        held = replace(FIRST + SSLO + DNS, FIRST + DNS)
        assert held['status'] == 'REVIEW' and held['change_report']['decision'] == 'BLOCK'
        assert any(f['code'] == 'DNS_SCOPE' for f in held['findings'])
        expect(at('#vState')).to_have_text('Change blocked')
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vScript')).to_be_empty()

        run(SSLO)
        expect(action).to_have_count(0)
        run(original)
        preview.click()
        action.evaluate('el=>{window.oldAction=el}')
        for label, baseline in [('absent', base), ('different', base + SSLO.replace('nominal', 'none'))]:
            load(label + '.conf', baseline)
            page.evaluate('oldAction.click()')
            expect(editor).to_have_value(original)
            run(original)
            expect(action).to_have_count(0)
            expect(at('#vSaveUndo')).to_be_disabled()
            expect(at('#vState')).to_have_text('Change blocked')
        assert len(prompts) == 3 and not errors, (prompts, errors)
        print(width, module, 'passed local SSLO omission, cancel, stale draft and file, inverse and retained hold', flush=True)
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
