"""Chrome regression for a reordered SSLO triple and its separately tested pair."""
import os
from http.server import ThreadingHTTPServer
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

fixture = run_path(str(Path(__file__).with_name('rc91-component-browser.py')))
Assets, digest, PROVISION = (fixture[k] for k in ('Assets', 'digest', 'PROVISION'))


def exercise(browser, origin, width):
    profile = 'asm,ltm' if width == 320 else 'apm,ltm'
    page = browser.new_page(viewport={'width': width, 'height': 850}, service_workers='block')
    page.set_default_timeout(10000)
    errors, prompts = [], []
    page.on('pageerror', lambda error: errors.append(str(error)))
    page.on('response', lambda r: errors.append(r.url) if r.status >= 400 else None)

    def offline(route):
        if route.request.method == 'GET' and route.request.url.startswith(origin):
            return route.continue_()
        errors.append(route.request.url)
        route.abort()

    page.route('**/*', offline)
    # Observe real worker inputs without providing verdicts or replacing replies.
    page.add_init_script("""window.calls=[];
        window.Worker=class extends Worker {
          constructor(url,...options) {
            super(url,...options);
            this.path=new URL(url,location.href).pathname;
          }
          postMessage(data,...options) {
            calls.push({path:this.path,base:data.base,change:data.change,
              cleared:['vSave','vSaveUndo','vDownloadConf','vSend'].every(id=>document.getElementById(id).disabled)
                && !document.getElementById('vCheckComponent')});
            super.postMessage(data,...options);
          }
        };""")
    at = page.locator

    def answer(dialog, accept):
        prompts.append((dialog.type, dialog.message))
        dialog.accept() if accept else dialog.dismiss()

    def review(draft):
        expect(at('#vReview')).to_be_visible()
        expect(at('#vRun')).to_be_enabled()
        expect(at('#vMerge')).to_have_value(draft)
        expect(at('#vItems')).to_contain_text('Accepted by the lab VE')
        expect(at('#vState')).to_have_text('Change blocked')
        expect(at('#vNative')).to_have_text('Not run')
        expect(at('#vSend')).to_be_disabled()
        at('#vSave').click()
        report = page.evaluate('JSON.parse(downloads.at(-1).body)')
        assert report['device'] is None and report['sendable'] is False
        tx = report['tx']
        assert tx['native_verified'] is False
        assert tx['change_report']['decision'] == 'BLOCK'
        observation = report['recordedMerge']
        assert observation['match'] and observation['blocked'] and not observation['eligible']
        ref = observation['record']
        assert ref['exact'] and ref['native'] == 'ACCEPTED' and ref['modules'] == profile
        hashes = tx['change_report']['sha256']
        assert ref['proposalSha256'] == hashes['proposal'] == digest(draft)
        assert ref['baselineSha256'] == hashes['baseline']
        return tx

    def edit(draft):
        at('[data-v=vConfig]').click()
        at('#vMerge').fill(draft)
        for selector in ('#vSave', '#vSaveUndo', '#vDownloadConf', '#vSend'):
            expect(at(selector)).to_be_disabled()
        expect(at('#vItems')).to_be_empty()
        expect(at('#vCheckComponent')).to_have_count(0)

    try:
        page.goto(origin)
        if not at('#verifyDialog').is_visible():
            at('#openVerify').click()
        at('#vFormat').select_option('merge')
        at('#vTripleBuilder > summary').click()
        expect(at('#vTripleCase option')).to_have_count(816)
        at('#vTripleProfile').select_option(profile)
        at('#vTripleCase').select_option('36')
        at('#vTripleGenerate').click()
        action, items = at('#vCheckComponent'), at('#vItems')
        expect(action).to_have_text('Check the two components only')
        expect(items).to_contain_text('The recorded pair lists LTM before ASM. Review the order below.')
        original = at('#vMerge').input_value()
        assert original.count(PROVISION) == 1
        assert original.startswith('asm policy ') and original.endswith(PROVISION)
        expected = original.removesuffix(PROVISION).splitlines(keepends=True)
        assert len(expected) == 3 and expected[1].startswith('ltm pool ') and expected[2].startswith('ltm virtual ')
        pair = expected[1] + expected[2] + expected[0]
        before = review(original)
        baseline = before['change_report']['sha256']['baseline']
        assert before['status'] == 'REVIEW' and not before['rollback_gate']['verified']
        assert any(f['code'] == 'FIRST_USE_RESIDUE' for f in before['findings'])
        expect(at('#vBack')).to_have_text('Blocked')
        panel = action.locator('..')
        panel.locator('summary').click()
        assert panel.locator('pre').text_content() == pair
        assert panel.evaluate('el=>el.scrollWidth<=el.clientWidth+1')
        prior_count = page.evaluate('calls.length')
        page.once('dialog', lambda dialog: answer(dialog, False))
        action.click()
        expect(at('#vMerge')).to_have_value(original)
        expect(at('#vSave')).to_be_enabled()
        expect(action).to_be_visible()
        assert page.evaluate('calls.length') == prior_count

        # A retained handler must be inert after a user changes the full proposal.
        action.evaluate('el=>{window.oldCheck=el}')
        changed = original + '# manual change\n'
        edit(changed)
        page.evaluate('oldCheck.click()')
        expect(at('#vMerge')).to_have_value(changed)
        assert page.evaluate('calls.length') == prior_count
        at('#vRun').click()
        expect(at('#vReview')).to_be_visible()
        expect(at('#vRun')).to_be_enabled()
        expect(items).not_to_contain_text('Verification stopped')
        expect(items).not_to_contain_text('Accepted by the lab VE')
        expect(action).to_have_count(0)

        # Restore the exact bytes and confirm replacement explicitly.
        edit(original)
        at('#vRun').click()
        expect(action).to_be_visible()
        expect(at('#vBack')).to_have_text('Blocked')
        expect(items).to_contain_text('The recorded pair lists LTM before ASM.')
        start = page.evaluate('calls.length')
        page.once('dialog', lambda dialog: answer(dialog, True))
        action.click()
        expect(items).to_contain_text('Two components only')
        expect(items).to_contain_text('The original three-component change stays blocked.')
        expect(action).to_have_count(0)
        assert len(prompts) == 2 and all(kind == 'confirm' and 'without SSLO provisioning' in msg
                                         for kind, msg in prompts)
        after = review(pair)
        assert after['status'] == 'PASS' and after['rollback_gate']['verified']
        assert after['change_report']['sha256']['baseline'] == baseline
        assert digest(pair) != digest(original)
        assert any(f['code'] == 'NO_BACKEND' for f in after['change_report']['factors'])
        assert all(f['code'] != 'FIRST_USE_RESIDUE' for f in after['findings'])
        expect(at('#vTx')).to_have_text('PASS')
        expect(at('#vBack')).to_have_text('Verified')
        calls = page.evaluate('calls.slice(' + str(start) + ')')
        assert [c['path'] for c in calls] == ['/offline-worker.js', '/rc88-native-worker.js']
        assert all(c['cleared'] and c['change'] == pair and digest(c['base']) == baseline for c in calls)
        edit(pair + '# revised pair\n')
        assert not errors, errors
        print(width, profile, 'passed SSLO triple 36, cancel, stale input, reorder and separate pair risk', flush=True)
    finally:
        page.close()


if __name__ == '__main__':
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as pw:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            browser = pw.chromium.launch(executable_path=os.environ['BROWSER'])
            for size in (320, 1280):
                exercise(browser, f'http://127.0.0.1:{server.server_port}/', size)
            browser.close()
        finally:
            server.shutdown()
