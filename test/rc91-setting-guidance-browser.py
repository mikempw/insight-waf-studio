"""Exercise local settings readback and the generated inverse with Chrome and the offline worker."""
from http.server import ThreadingHTTPServer
import os
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

Assets = run_path(str(Path(__file__).with_name('rc88-generator-browser.py')))['Assets']

# Explicit current value, proposed setting and exact TMSH needed to restore the file.
SETTINGS = (
    ('sys ntp', 'servers { time.example.invalid }', 'servers none',
     'modify sys ntp servers replace-all-with { time.example.invalid }\n'),
    ('sys url-db download-schedule urldb', 'status false', 'status true',
     'modify sys url-db download-schedule urldb status false\n'),
    ('analytics global-settings',
     'offbox-protocol tcp offbox-tcp-addresses { 192.0.2.18 } offbox-tcp-port 514',
     'offbox-protocol none offbox-tcp-addresses none offbox-tcp-port 0',
     'modify analytics global-settings offbox-protocol tcp offbox-tcp-addresses '
     'replace-all-with { 192.0.2.18 } offbox-tcp-port 514\n'),
)


def exercise(browser, origin, width):
    page = browser.new_page(viewport={'width': width, 'height': 880}, service_workers='block')
    page.set_default_timeout(10000)
    errors = []
    page.on('pageerror', lambda error: errors.append(str(error)))
    page.on('download', lambda _: errors.append('Unexpected file download'))

    def local_only(route):
        if route.request.method == 'GET' and route.request.url.startswith(origin + '/'):
            return route.continue_()
        errors.append('Unexpected network request')
        route.abort()

    page.route('**/*', local_only)
    page.goto(origin + '/')
    at = page.locator
    at('#vFormat').select_option('merge')
    items = at('#vItems')

    def review(name, original, change, heading, reverse=None):
        at('[data-v=vConfig]').click()
        at('#vFile').set_input_files({'name': name, 'mimeType': 'text/plain', 'buffer': original.encode()})
        expect(at('#vBaseline')).to_contain_text(name)
        expect(at('#vScript')).to_be_empty()
        expect(at('#vSaveUndo')).to_be_disabled()
        at('#vMerge').fill(change)
        at('#vRun').click()
        expect(at('#vReview')).to_be_visible()
        expect(items).to_contain_text(heading)
        expect(items).not_to_contain_text('Supply or correct the rollback commands')
        expect(items).not_to_contain_text('Recorded appliance result')
        expect(at('#vMerge')).to_have_value(change)
        expect(at('#vSend')).to_be_disabled()
        expect(at('#vNative')).to_have_text('Not run')
        expect(at('#vDownloadConf')).to_be_disabled()
        assert items.evaluate('el => el.scrollWidth <= el.clientWidth + 1')
        at('[data-v=vUndo]').click()
        expect(at('#vUndo')).to_be_visible()
        if reverse:
            expect(at('#vTx')).to_have_text('PASS')
            expect(at('#vBack')).to_have_text('Verified')
            expect(at('#vReverse')).to_contain_text('restored the modeled configuration')
            assert at('#vScript').text_content() == reverse
            # The static fixture captures the save in memory without touching the filesystem.
            at('#vSaveUndo').click()
            page.wait_for_function('window.downloads.length === 1')
            saved = page.evaluate('window.downloads.pop()')
            assert saved == {'name': 'rollback.tmsh', 'body': reverse, 'type': 'text/plain'}
        else:
            expect(at('#vState')).to_have_text('Change blocked')
            expect(at('#vBack')).to_have_text('Blocked')
            expect(at('#vScript')).to_be_empty()
            expect(at('#vSaveUndo')).to_be_disabled()
        assert page.evaluate('window.downloads.length') == 0

    for module in ('asm', 'apm'):
        baseline = ('#TMSH-VERSION: 17.5.1.6\n'
                    'sys global-settings { hostname lab.example.invalid }\n'
                    f'sys provision {module} {{ level nominal }}\n'
                    'sys provision ltm { level nominal }\n')
        for index, (key, before, after, inverse) in enumerate(SETTINGS):
            prefix = f'{module}-{index}'
            change = f'{key} {{ {after} }}\n'
            review(prefix + '-explicit.conf', baseline + f'{key} {{ {before} }}\n', change,
                   'Setting restored in the model', inverse)
            expect(items).to_contain_text('only that excerpt')
            for kind, stanza, heading in (
                ('missing', '', 'Setting absent from the file'),
                ('empty', key + ' { }\n', 'Check the original setting'),
            ):
                review(f'{prefix}-{kind}.conf', baseline + stanza, change, heading)
                expect(items).to_contain_text('Never substitute lab values')
                expect(at('#vReverse')).to_contain_text('explicit prior setting')
                expect(at('#vRisk')).to_have_text('BLOCK')

        sslo = 'sys provision sslo { level nominal }\n'
        review(module + '-unchanged.conf', baseline + sslo, sslo, 'Setting already matches')
        expect(items).to_contain_text('Do not disable')
        expect(at('#vReverse')).to_contain_text('No change to reverse')
        review(module + '-absent.conf', baseline, sslo, 'Setting absent from the file')
        expect(items).to_contain_text('FIRST_USE_RESIDUE')
        expect(at('#vReverse')).to_contain_text('Do not infer a disable command')
    assert not errors, errors
    page.close()
    print(width, 'passed both local profiles, explicit settings, missing and empty controls, SSLO holds', flush=True)


if __name__ == '__main__':
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as p:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            browser = p.chromium.launch(executable_path=os.environ['BROWSER'])
            for size in (320, 1280):
                exercise(browser, f'http://127.0.0.1:{server.server_port}', size)
            browser.close()
        finally:
            server.shutdown()
