"""Run the bundled generator and WASM verifier in Chrome without a backend."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

PUBLIC = Path(__file__).resolve().parents[1] / 'public'
BOOT = b"""
import {verification} from './verification.mjs';
window.downloads=[];
verification({$:id=>document.getElementById(id),work:{state:()=>({})},
  download:(name,body,type)=>window.downloads.push({name,body,type})});
document.getElementById('openVerify').click();
"""


class Assets(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        name = self.path[1:]
        path = PUBLIC / name
        if not name:
            content = (PUBLIC / 'index.html').read_bytes().replace(b'/app.mjs', b'/fixture.mjs')
            mime = 'text/html'
        elif name == 'fixture.mjs':
            content, mime = BOOT, 'text/javascript'
        elif name == 'favicon.ico':
            self.send_response(204)
            self.end_headers()
            return
        elif (name == path.name and path.suffix in ('.js', '.mjs', '.css')
              and path.is_file() and not path.is_symlink()):
            content = path.read_bytes()
            mime = 'text/css' if name.endswith('.css') else 'text/javascript'
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header('Content-Type', mime + '; charset=utf-8')
        self.send_header('Content-Length', str(len(content)))
        self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'none'")
        self.end_headers()
        self.wfile.write(content)


def exercise(browser, origin, width):
    page = browser.new_page(viewport={'width': width, 'height': 850}, service_workers='block')
    page.set_default_timeout(7000)
    errors, prompts = [], []
    page.on('pageerror', lambda error: errors.append(str(error)))
    # Chrome may detach a fast worker before Playwright delivers its
    # worker event. Record the actual constructor call in the page.
    page.add_init_script('''window.workerCalls = [];
        window.Worker = class extends Worker {
          constructor(url, ...options) {
            super(url, ...options);
            workerCalls.push(new URL(url, location.href).href);
          }
        };''')

    def workers():
        return page.evaluate('window.workerCalls')

    page.on('response', lambda r: errors.append(r.url) if r.status >= 400 else None)

    def local_only(route):
        if route.request.method == 'GET' and route.request.url.startswith(origin):
            return route.continue_()
        errors.append(route.request.url)
        route.abort()

    def confirm(dialog):
        prompts.append(dialog.type)
        if dialog.type == 'confirm' and allow_replace:
            dialog.accept()
        else:
            dialog.dismiss()

    allow_replace = False
    page.route('**/*', local_only)
    page.on('dialog', confirm)
    page.goto(origin)
    at = page.locator
    config = at('[data-v=vConfig]')
    editor = at('#vMerge')
    items = at('#vItems')
    generator = at('#vGenerator')
    kind = at('#vKind')
    prefix = at('#vPrefix')
    button = at('#vGenerate')

    def show():
        config.click()
        at('#vFormat').select_option('merge')
        if not generator.evaluate('d=>d.open'):
            generator.locator('summary').click()
        expect(button).to_be_visible()
        assert generator.evaluate('d=>d.scrollWidth <= d.clientWidth + 1'), width

    def generate(selection, name):
        show()
        kind.select_option(selection)
        prefix.fill(name)
        count = len(workers())
        button.click()
        expect(at('#vReview')).to_be_visible()
        expect(at('#vRun')).to_be_enabled()
        expect(items).not_to_contain_text('Verification stopped')
        assert origin + 'offline-worker.js' in workers()[count:], selection
        expect(at('#vSend')).to_be_disabled()
        expect(at('#vSendBox')).to_be_hidden()
        expect(at('#vNative')).to_have_text('Not run')
        return editor.input_value()

    expect(at('#vFormat')).to_have_value('tmsh')
    expect(generator).to_be_hidden()
    show()
    expect(prefix).to_have_value('qa')
    expect(kind).to_have_value('service')
    expect(kind.locator('option')).to_have_count(4)
    editor.fill('draft without a baseline')
    for selector in ('#vSample', '#vRecorded'):
        with page.expect_event('dialog'):
            at(selector).click()
        expect(editor).to_have_value('draft without a baseline')
        expect(at('#vFormat')).to_have_value('merge')
    assert prompts == ['confirm', 'confirm']
    prompts.clear()
    editor.fill('')
    for selector, bad, message in [
            ('#vPrefix', 'bad/name', 'beginning with a letter'),
            ('#vFirst', '999.0.0.1', 'valid IPv4'),
            ('#vVip', at('#vFirst').input_value(), 'distinct addresses')]:
        field = at(selector)
        original_value = field.input_value()
        field.fill(bad)
        button.click()
        expect(at('#vInputError')).to_contain_text(message)
        expect(editor).to_have_value('')
        expect(at('#vSaveUndo')).to_be_disabled()
        field.fill(original_value)
    # Values equal to the other template's default are still user edits.
    first = at('#vFirst')
    first.fill('192.0.2.37')
    kind.select_option('node')
    expect(first).to_have_value('192.0.2.37')
    first.fill('192.0.2.81')
    kind.select_option('dns')
    kind.select_option('service')
    expect(first).to_have_value('192.0.2.37')
    first.fill('192.0.2.81')
    kind.select_option('missing')
    kind.select_option('node')
    expect(first).to_have_value('192.0.2.81')
    first.fill('192.0.2.37')
    service = generate('service', 'qa')
    assert 'ltm virtual /Common/qa_service' in service and 'ltm pool /Common/qa_pool' in service
    expect(items).to_contain_text('Accepted by the lab VE')
    expect(items).to_contain_text('No live check or deployment approval')
    expect(at('#vTx')).to_have_text('PASS')
    expect(at('#vBack')).to_have_text('Verified')
    expect(at('#vScript')).to_contain_text('delete ltm virtual /Common/qa_service')
    assert not prompts

    config.click()
    prefix.fill('pending')
    expect(at('#vPendingNote')).to_contain_text('Generate and verify offline')
    expect(items).to_be_empty()
    expect(at('#vSaveUndo')).to_be_disabled()
    expect(at('#vDownloadConf')).to_be_disabled()
    before = len(workers())
    at('#vRun').click()
    expect(at('#vState')).to_have_text('Input needed')
    expect(editor).to_have_value(service)
    assert len(workers()) == before
    at('#vKeepMerge').click()
    expect(at('#vPendingMerge')).to_be_hidden()
    editor.fill(service.replace('192.0.2.81', '192.0.2.89'))
    expect(items).to_be_empty()
    expect(at('#vSaveUndo')).to_be_disabled()
    at('#vRun').click()
    expect(items).to_contain_text('model prediction only')
    expect(items).not_to_contain_text('Accepted by the lab VE')

    # Removing just the pool reproduces the archived declaration. The
    # paired run retained the rejection but supplied a more specific code.
    config.click()
    example = page.evaluate("async()=> (await import('/rc88-ltm-examples.mjs')).ltmExamples[0].text")
    editor.fill(''.join(line for line in example.splitlines(True) if not line.startswith(('ltm pool ', 'ltm virtual /Common/qa_other '))))
    at('#vRun').click()
    expect(items).to_contain_text('Rejected by MCPD (01020056)')
    expect(items).to_contain_text('Earlier lab rejection code 01020036')
    expect(items).to_contain_text('Include the referenced pool')
    before = editor.input_value()
    items.get_by_text('Compare a lab alternative', exact=True).click()
    items.get_by_role('button', name='Check alternative offline').click()
    expect(items).to_contain_text('Alternative only')
    expect(items).to_contain_text('The original proposal is unchanged.')
    expect(editor).to_have_value(before)
    expect(at('#vState')).to_have_text('Change blocked')
    expect(at('#vDownloadConf')).to_be_hidden()
    expect(at('#vSaveUndo')).to_be_disabled()

    config.click()
    held = ''.join(line for line in example.splitlines(True) if not line.startswith('ltm virtual /Common/qa_other '))
    held = held.replace('qa_pool { members', 'qa_pool { min-active-members 3 members')
    editor.fill(held)
    at('#vRun').click()
    items.get_by_role('button', name='Rehearse rollback offline').click()
    expect(items).to_contain_text('Separate lab example', timeout=15000)
    expect(items).to_contain_text('Example inverse only')
    expect(editor).to_have_value(held)
    expect(at('#vSaveUndo')).to_be_disabled()
    expect(at('#vDownloadConf')).to_be_hidden()
    expect(at('#vState')).to_have_text('Change blocked')

    config.click()
    editor.fill(held.replace('/Common/qa_', '/Common/demo_'))
    at('#vRun').click()
    expect(items).to_contain_text('Similar lab example')
    expect(items).to_contain_text('This proposal remains unverified')
    expect(items).not_to_contain_text('Accepted by the lab VE')
    expect(at('#vSaveUndo')).to_be_disabled()
    expect(at('#vDownloadConf')).to_be_hidden()
    expect(at('#vState')).to_have_text('Change blocked')

    allow_replace = True
    missing = generate('missing', 'qa')
    assert 'defaults-from /Common/qa_missing' in missing
    expect(items).to_contain_text('Rejected by MCPD')
    expect(items).to_contain_text('01020036')
    expect(items).not_to_contain_text('Accepted by the lab VE')
    expect(at('#vState')).to_have_text('Change blocked')
    expect(at('#vBack')).to_have_text('Blocked')
    expect(at('#vSaveUndo')).to_be_disabled()
    expect(at('#vScript')).to_be_empty()

    custom = generate('service', 'custom')
    assert custom == service.replace('/Common/qa_', '/Common/custom_')
    expect(items).to_contain_text('No matching declaration')
    expect(items).to_contain_text('model prediction only')
    expect(items).not_to_contain_text('Accepted by the lab VE')
    expect(items).not_to_contain_text('Rejected by MCPD')
    expect(at('#vScript')).to_contain_text('delete ltm virtual /Common/custom_service')

    custom_node = generate('node', 'custom')
    expect(at('#vState')).to_have_text('Review needed')
    expect(items).to_contain_text('Appliance outcome unknown')
    at('#vSave').click()
    report = page.evaluate('JSON.parse(window.downloads.at(-1).body).recordedMerge')
    assert report['blocked'] is report['comparison']['blocked'] is True
    assert report['comparison']['decision'] == 'UNKNOWN'
    assert report['comparison']['reviewRequired'] is True
    assert report['eligible'] is False
    # The downloadable draft is for local editing, independent of appliance acceptance.
    at('#vDownloadConf').click()
    page.wait_for_function("body=>downloads.at(-1).body===body", arg=custom_node)
    node = generate('node', 'qa')
    expect(items).to_contain_text('Accepted by the lab VE')
    assert node.startswith('ltm node /Common/qa_node ') and 'ltm pool' not in node
    expect(at('#vTx')).to_have_text('PASS')
    expect(at('#vScript')).to_contain_text('delete ltm node /Common/qa_node')
    dns = generate('dns', 'qa')
    expect(items).to_contain_text('Accepted by the lab VE')
    expect(at('#vTx')).to_have_text('PASS')
    expect(at('#vBack')).to_have_text('Verified')
    assert dns == 'ltm profile dns /Common/qa_dns { defaults-from /Common/dns }\n'
    expect(items).not_to_contain_text('Rejected by MCPD')

    show()
    original = 'ltm node /Common/original { address 192.0.2.100 }\n'
    at('#vFile').set_input_files({'name': 'original.conf', 'mimeType': 'text/plain', 'buffer': ('#TMSH-VERSION: 17.5.1.6\n' + original).encode()})
    expect(at('#vBaseline')).to_contain_text('original.conf')
    expect(button).to_be_enabled()
    editor.fill(service)
    at('#vRun').click()
    expect(items).to_contain_text('Local baseline. This check makes no changes.')
    expect(items).not_to_contain_text('Recorded appliance result')
    expect(items).not_to_contain_text('Accepted by the lab VE')
    config.click()
    editor.fill(original)
    allow_replace = False
    prompts.clear()
    before = len(workers())
    kind.select_option('service')
    with page.expect_event('dialog'):
        button.click()
    assert prompts == ['confirm']
    expect(editor).to_have_value(original)
    expect(at('#vBaseline')).to_contain_text('original.conf')
    expect(at('#vConfig')).to_be_visible()
    assert len(workers()) == before
    allow_replace = True
    assert generate('service', 'qa') == service
    assert prompts == ['confirm', 'confirm']
    expect(at('#vBaseline')).not_to_contain_text('original.conf')
    expect(items).to_contain_text('Accepted by the lab VE')
    download = at('#vDownloadConf')
    def blocked_download():
        expect(download).to_be_disabled()
        expect(download).to_be_hidden()
        before = page.evaluate('window.downloads.length')
        download.evaluate('button=>button.onclick()')
        assert page.evaluate('window.downloads.length') == before

    def save_proposal(expected):
        expect(download).to_be_visible()
        expect(download).to_be_enabled()
        before = page.evaluate('window.downloads.length')
        download.click()
        page.wait_for_function('count=>window.downloads.length>count', arg=before)
        assert page.evaluate('window.downloads.slice(-1)[0]') == {
            'name': 'modeled-proposal.conf', 'body': expected, 'type': 'text/plain'}

    save_proposal(service)
    config.click()
    lab = at('details#vLabBaseline')
    examples = at('details#vExamples')
    menu = at('#vExample')
    profile = at('#vLabProfile')
    expect(at('#vLab')).to_have_count(1)
    lab.locator('summary').click()
    expect(profile.locator('option[value="asm,ltm"]')).to_have_count(1)
    expect(profile.locator('option[value="apm,ltm"]')).to_have_count(1)
    expect(profile.locator('option[value="afm,asm,gtm,ltm"]')).to_have_count(1)
    examples.locator('summary').click()
    expect(menu.locator('option')).to_have_count(6)
    for detail in [lab, examples]:
        assert detail.evaluate('d=>d.scrollWidth<=d.clientWidth+1'), (width, detail)
    records = page.evaluate("async()=> (await import('/rc88-ltm-examples.mjs')).ltmExamples")
    rejected = [(str(i), row) for i, row in enumerate(records) if row['fixIndex'] is not None]
    assert len(rejected) == 6
    assert menu.locator('option').all_text_contents() == [row['name'] for _, row in rejected]
    for index, row in rejected:
        menu.select_option(index)
        expect(at('#vExplanation')).to_have_text(row['explanation'])
        for action, value in [('vTryExample', row), ('vTryFix', records[row['fixIndex']])]:
            count = len(workers())
            at('#' + action).click()
            expect(at('#vReview')).to_be_visible()
            expect(at('#vRun')).to_be_enabled()
            assert origin + 'offline-worker.js' in workers()[count:], value['name']
            expect(editor).to_have_value(value['text'])
            expect(at('#vBaseline')).to_contain_text('ASM + LTM')
            expect(at('#vSend')).to_be_disabled()
            expect(at('#vNative')).to_have_text('Not run')
            if action == 'vTryExample':
                expect(items).to_contain_text('Rejected by MCPD (' + value['code'] + ')')
                expect(items).not_to_contain_text('Accepted by the lab VE')
                expect(at('#vState')).to_have_text('Change blocked')
                expect(at('#vTx')).to_have_text('FAIL')
                expect(at('#vBack')).to_have_text('Blocked')
                expect(at('#vSaveUndo')).to_be_disabled()
                blocked_download()
            else:
                expect(items).to_contain_text('Accepted by the lab VE')
                expect(items).not_to_contain_text('Rejected by MCPD')
                expect(at('#vTx')).to_have_text('PASS')
                expect(at('#vBack')).to_have_text('Verified')
                expect(at('#vSaveUndo')).to_be_enabled()
                save_proposal(value['text'])
            config.click()

    # Keep the declaration identical. Only change the modeled profile.
    proposal = editor.input_value()
    profile.select_option('afm,asm,gtm,ltm')
    expect(items).to_be_empty()
    expect(at('#vPendingNote')).to_contain_text('Use this baseline')
    blocked_download()
    before = len(workers())
    at('#vRun').click()
    expect(at('#vState')).to_have_text('Input needed')
    assert len(workers()) == before
    allow_replace = False
    at('#vUseLab').click()
    expect(at('#vBaseline')).to_contain_text('ASM + LTM')
    expect(editor).to_have_value(proposal)
    expect(items).to_be_empty()
    expect(at('#vSave')).to_be_disabled()
    allow_replace = True
    at('#vUseLab').click()
    expect(at('#vBaseline')).to_contain_text('AFM + ASM + GTM + LTM')
    expect(editor).to_have_value(proposal)
    expect(items).to_be_empty()
    expect(at('#vSaveUndo')).to_be_disabled()
    blocked_download()
    at('#vRun').click()
    expect(items).to_contain_text('exact profile and replay baseline are unconfirmed')
    expect(at('#vState')).to_have_text('Review needed')
    at('#vSave').click()
    evidence = page.evaluate('JSON.parse(window.downloads.at(-1).body).recordedMerge')
    assert evidence['blocked'] is evidence['comparison']['blocked'] is True
    assert not evidence['match'] and 'record' not in evidence
    expect(items).not_to_contain_text('Accepted by the lab VE')
    expect(items).not_to_contain_text('Rejected by MCPD')
    expect(at('#vNative')).to_have_text('Not run')
    expect(at('#vSend')).to_be_disabled()

    config.click()
    profile.select_option('asm,ltm')
    at('#vUseLab').click()
    expect(at('#vBaseline')).to_contain_text('ASM + LTM')
    expect(items).to_be_empty()
    blocked_download()
    at('#vRun').click()
    expect(items).to_contain_text('Accepted by the lab VE')
    save_proposal(proposal)
    # A change without an input event leaves the button enabled. Its own
    # digest check must still prevent saving stale verification results.
    saved = page.evaluate('window.downloads.length')
    editor.evaluate("field=>field.value=field.value.replace('ratio 65535 ', 'ratio 65536 ')")
    assert editor.input_value() != proposal
    expect(download).to_be_enabled()
    download.evaluate('button=>button.onclick()')
    assert page.evaluate('window.downloads.length') == saved
    config.click()
    editor.fill(proposal + '\n')
    blocked_download()
    assert not errors, errors
    page.close()
    print(f'{width}px passed generator, recorded acceptance/rejection, all six fixes, profile isolation and downloads')


if __name__ == '__main__':
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as pw:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            browser = pw.chromium.launch(executable_path=os.environ['BROWSER'])
            for width in (1280, 375):
                exercise(browser, f'http://127.0.0.1:{server.server_port}/', width)
            browser.close()
        finally:
            server.shutdown()
