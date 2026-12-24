"""Chrome regression for the narrowly scoped SSLO alternative. Local assets only."""
import hashlib
import os
from http.server import ThreadingHTTPServer
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

Assets = run_path(str(Path(__file__).with_name('rc88-generator-browser.py')))['Assets']
PROVISION = 'sys provision sslo { level nominal }\n'


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def exercise(browser, origin, width, profile, module, status):
    page = browser.new_page(viewport={'width': width, 'height': 850}, service_workers='block')
    page.set_default_timeout(8000)
    errors, prompts = [], []
    page.on('pageerror', lambda err: errors.append(str(err)))
    page.on('response', lambda r: errors.append(r.url) if r.status >= 400 else None)

    def local_only(route):
        if route.request.method == 'GET' and route.request.url.startswith(origin):
            return route.continue_()
        errors.append(route.request.url)
        route.abort()

    page.route('**/*', local_only)
    # Capture dispatch state without replacing the workers or their replies.
    page.add_init_script("""window.calls = [];
        window.Worker = class extends Worker {
          constructor(url, ...args) {
            super(url, ...args);
            this.path = new URL(url, location.href).pathname;
          }
          postMessage(data, ...args) {
            calls.push({path:this.path, base:data.base, change:data.change,
              cleared:['vSave','vSaveUndo','vDownloadConf','vSend'].every(id=>document.getElementById(id).disabled)
                && !document.getElementById('vCheckComponent')});
            super.postMessage(data, ...args);
          }
        };""")
    page.goto(origin)
    at = page.locator
    if not at('#verifyDialog').is_visible():
        at('#openVerify').click()
    at('#vFormat').select_option('merge')
    at('#vPairBuilder > summary').click()
    at('#vPairProfile').select_option(profile)
    at('#vPairFirst').select_option(module)
    at('#vPairSecond').select_option('sslo')
    at('#vPairGenerate').click()
    action, items = at('#vCheckComponent'), at('#vItems')

    def review(draft):
        expect(at('#vReview')).to_be_visible()
        expect(at('#vRun')).to_be_enabled()
        expect(items).not_to_contain_text('Verification stopped')
        expect(items).to_contain_text('Accepted by the lab VE')
        expect(at('#vSend')).to_be_disabled()
        expect(at('#vNative')).to_have_text('Not run')
        at('#vSave').click()
        report = page.evaluate('JSON.parse(downloads.at(-1).body)')
        assert report['sendable'] is False and report['device'] is None
        assert report['tx']['native_verified'] is False
        assert report['tx']['change_report']['sha256']['proposal'] == digest(draft)
        ref = report['recordedMerge']['record']
        assert ref['exact'] and ref['native'] == 'ACCEPTED' and ref['modules'] == profile
        assert ref['proposalSha256'] == digest(draft)
        assert ref['baselineSha256'] == report['tx']['change_report']['sha256']['baseline']
        return ref['baselineSha256']

    def answer(dialog, accept):
        prompts.append((dialog.type, dialog.message))
        dialog.accept() if accept else dialog.dismiss()

    def choose(accept):
        page.once('dialog', lambda dialog: answer(dialog, accept))
        action.click()

    expect(action).to_be_visible()
    expect(at('#vState')).to_have_text('Change blocked')
    expect(at('#vBack')).to_have_text('Blocked')
    original = at('#vMerge').input_value()
    assert original.count(PROVISION) == 1
    component = original.replace(PROVISION, '')
    assert component.strip()
    baseline = review(original)
    preview = action.locator('..')
    preview.locator('summary').click()
    assert preview.locator('pre').text_content() == component
    assert preview.evaluate('el=>el.scrollWidth<=el.clientWidth+1')
    initial = page.evaluate('calls.length')
    choose(False)
    expect(at('#vMerge')).to_have_value(original)
    expect(at('#vSave')).to_be_enabled()
    expect(action).to_be_visible()
    assert page.evaluate('calls.length') == initial
    choose(True)
    expect(items).to_contain_text('Component only')
    expect(items).to_contain_text('The original pair remains blocked')
    expect(action).to_have_count(0)
    assert len(prompts) == 2 and all(kind == 'confirm' and 'without SSLO provisioning' in message
                                     for kind, message in prompts)
    expect(at('#vMerge')).to_have_value(component)
    expect(at('#vTx')).to_have_text(status)
    if status == 'REVIEW':
        expect(at('#vBack')).to_have_text('Blocked')
        expect(at('#vState')).to_have_text('Change blocked')
    assert review(component) == baseline
    calls = page.evaluate('calls')
    for group, draft in [(calls[:initial], original), (calls[initial:], component)]:
        assert [c['path'] for c in group] == ['/offline-worker.js', '/rc88-native-worker.js']
        assert all(c['cleared'] and c['change'] == draft and digest(c['base']) == baseline for c in group)

    # After a customer edit, neither the recorded result nor its download survives.
    at('[data-v=vConfig]').click()
    at('#vMerge').fill(component + '# changed\n')
    expect(at('#vSave')).to_be_disabled()
    expect(at('#vSaveUndo')).to_be_disabled()
    expect(at('#vDownloadConf')).to_be_disabled()
    expect(items).to_be_empty()
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(at('#vRun')).to_be_enabled()
    expect(items).not_to_contain_text('Verification stopped')
    expect(items).not_to_contain_text('Accepted by the lab VE')
    expect(action).to_have_count(0)
    assert not errors, errors
    page.close()
    print(width, module, profile, status, 'passed exact pair, confirmation, component and edit checks', flush=True)


if __name__ == '__main__':
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as pw:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            browser = pw.chromium.launch(executable_path=os.environ['BROWSER'])
            for case in [(320, 'asm,ltm', 'auth', 'PASS'), (375, 'apm,ltm', 'gtm', 'REVIEW'),
                         (1280, 'asm,ltm', 'asm', 'PASS')]:
                exercise(browser, f'http://127.0.0.1:{server.server_port}/', *case)
            browser.close()
        finally:
            server.shutdown()
