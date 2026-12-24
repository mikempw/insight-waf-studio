"""Check the packaged TMSH order evidence in local Chrome without a backend."""
import hashlib
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
from runpy import run_path
import subprocess
from threading import Thread

from playwright.sync_api import expect, sync_playwright

TEST = Path(__file__).resolve().parent
Assets = run_path(str(TEST / 'rc88-generator-browser.py'))['Assets']


def fixtures():
    # Read directly from the pinned lab vectors, independently of UI lookup data.
    raw = subprocess.check_output([
        'node', '--input-type=module', '-e',
        "import {orderVectors} from './rc91-order-vectors.mjs';"
        "process.stdout.write(JSON.stringify(orderVectors()));"
    ], cwd=TEST)
    record = json.loads((TEST / 'rc91-ve-order.json').read_bytes())
    assert hashlib.sha256(raw).hexdigest() == record['vectorDigest']
    assert record['validationOnly'] and record['unchanged'] and not record['rollbackVerified']
    assert record['profiles'] == ['asm,ltm', 'apm,ltm']
    first, second = record['reports']
    assert first == second and len(first) == 20
    cases = {}
    for vector, (name, outcome, code) in zip(json.loads(raw), first, strict=True):
        assert vector['id'] == name and name not in cases
        assert outcome == ('MCPD_REJECTED' if code else 'ACCEPTED')
        cases[name] = ('\n'.join(vector['commands']), code)
    assert cases['scoped-vlan-first'][1] == '01070623:3'
    assert all(cases[key][1] is None for key in ('https-forward', 'https-leave-node', 'https-node-first'))
    return cases


def exercise(browser, origin, width, cases):
    page = browser.new_page(viewport={'width': width, 'height': 850}, service_workers='block')
    page.set_default_timeout(7000)
    errors = []
    page.on('pageerror', lambda error: errors.append(str(error)))

    def assets_only(route):
        request = route.request
        if request.method == 'GET' and request.url.startswith(origin) and re.fullmatch(
                r'(?:[\w.-]+\.(?:m?js|css)|favicon\.ico)?', request.url[len(origin):]):
            route.continue_()
        else:
            errors.append('Unexpected ' + request.method + ' request')
            route.abort()

    page.route('**/*', assets_only)
    page.goto(origin)
    at = page.locator
    if not at('#verifyDialog').is_visible():
        at('#openVerify').click()
    items, batch = at('#vItems'), at('#vBatch')

    def review(commands):
        if not batch.is_visible():
            at('[data-v=vConfig]').click()
        batch.fill(commands)
        expect(items).to_be_empty()
        at('#vRun').click()
        expect(at('#vReview')).to_be_visible()
        expect(at('#vRun')).to_be_enabled()
        expect(batch).to_have_value(commands)
        expect(at('#vSend')).to_be_disabled()
        expect(at('#vSendBox')).to_be_hidden()
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vBack')).to_have_text('Device unknown')

    alternative = page.get_by_role('button', name='Review combined cleanup example', exact=True)
    for name, (commands, code) in cases.items():
        review(commands)
        expect(items).to_contain_text('Recorded MCPD result')
        expect(items).to_contain_text('validation-only transactions')
        expect(items).to_contain_text('No change was committed')
        if code:
            expect(at('#vState')).to_have_text('Change blocked')
            expect(at('#vTx')).to_have_text('Rejected by MCPD')
            expect(items).to_contain_text('Both lab VEs rejected these commands with ' + code)
            expect(items).not_to_contain_text('Both lab VEs accepted')
            if name == 'scoped-vlan-first':
                expect(items).to_contain_text('Delete the virtual server before its VLAN')
                page.once('dialog', lambda d: d.dismiss())
                alternative.click()
                expect(batch).to_have_value(commands)
                expect(at('#vState')).to_have_text('Change blocked')
            page.once('dialog', lambda d: d.accept())
            alternative.click()
            corrected = cases[name.split('-')[0] + '-canonical'][0]
            expect(batch).to_have_value(corrected)
            expect(items).to_contain_text('Both lab VEs accepted these commands')
            expect(items).to_contain_text('Check a separate rollback')
            expect(items).not_to_contain_text('Both lab VEs rejected')
            expect(at('#vTx')).to_have_text('Lab accepted')
            expect(at('#vSend')).to_be_disabled()
            expect(at('#vSaveUndo')).to_be_disabled()
            expect(alternative).to_have_count(0)
        else:
            expect(at('#vTx')).to_have_text('Lab accepted')
            expect(items).to_contain_text('Both lab VEs accepted these commands')
            expect(items).not_to_contain_text('Both lab VEs rejected')
        if name == 'https-leave-node':
            expect(items).to_contain_text('leaves a node')
        if name == 'https-node-first':
            expect(items).to_contain_text('separate rollback')

    # One byte changes a valid destination without breaking the command grammar.
    # Neither a positive nor a negative device observation can follow this edit.
    for name in ('https-node-first', 'scoped-vlan-first'):
        commands = cases[name][0]
        review(commands)
        expect(items).to_contain_text('Recorded MCPD result')
        edited = commands.replace('198.51.100.91:443', '198.51.100.92:443')
        assert commands != edited
        review(edited)
        expect(items).to_contain_text('MCPD result unknown')
        expect(items).not_to_contain_text('Recorded MCPD result')
        expect(items).not_to_contain_text('Both lab VEs')
        expect(at('#vTx')).not_to_have_text('Lab accepted')
        expect(at('#vTx')).not_to_have_text('Rejected by MCPD')
        expect(alternative).to_have_count(0)
        if name == 'scoped-vlan-first':
            expect(items).to_contain_text('The model predicts a rejection')

    assert not errors, errors
    page.close()
    print('Both recorded VE outcomes, all 20 command orders and edited draft isolation passed at', width, flush=True)


if __name__ == '__main__':
    vectors = fixtures()
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as pw:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            browser = pw.chromium.launch(executable_path=os.environ['BROWSER'])
            for size in (375, 1280):
                exercise(browser, f'http://127.0.0.1:{server.server_port}/', size, vectors)
            browser.close()
        finally:
            server.shutdown()
