"""Check prior-state TMSH guidance with local Chrome and the production offline worker."""
import os
import sys
from http.server import ThreadingHTTPServer
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

guidance = run_path(str(Path(__file__).with_name('rc91-setting-guidance-browser.py')))
Assets = guidance['Assets']
SETTINGS = guidance['SETTINGS']
SCOPES = ('time synchronization', 'ModuleNotLicensed', 'Log delivery and first use')


def exercise(browser, origin, width):
    origin = origin.rstrip('/')
    page = browser.new_page(viewport={'width': width, 'height': 880}, service_workers='block')
    page.set_default_timeout(10000)
    errors = []
    page.on('pageerror', lambda e: errors.append(str(e)))
    received = []
    page.on('download', lambda file: received.append(file))

    def local_only(route):
        if route.request.method == 'GET' and route.request.url.startswith(origin + '/'):
            return route.continue_()
        errors.append(route.request.url)
        route.abort()

    page.route('**/*', local_only)
    page.goto(origin + '/')
    at = page.locator
    fixture = page.evaluate('Array.isArray(window.downloads)')
    if not at('#verifyDialog').is_visible():
        at('#openVerify').click()
    at('#vFormat').select_option('tmsh')
    batch = at('#vBatch')
    items = at('#vItems')
    recorded = 'Recorded commands only'
    restored = 'Explicit setting restored offline'
    # No implicit lab prior, even for exact inputs.
    batch.fill(SETTINGS[0][-1])
    at('#vRun').click()
    expect(at('#vInputError')).to_contain_text('one explicit current stanza')
    expect(at('#vState')).to_have_text('Change blocked')
    expect(at('#vSaveUndo')).to_be_disabled()
    expect(items).to_be_empty()

    def check(label, baseline, proposal, expected=None, scope=None):
        at('[data-v=vConfig]').click()
        name = label + '.conf'
        at('#vFile').set_input_files({'name': name, 'mimeType': 'text/plain', 'buffer': baseline.encode()})
        expect(at('#vBaseline')).to_contain_text(name)
        expect(items).to_be_empty()
        batch.fill(proposal)
        at('#vRun').click()
        expect(at('#vReview')).to_be_visible()
        expect(at('#vState')).to_have_text('Change blocked')
        expect(at('#vNative')).to_have_text('Not run')
        expect(at('#vSend')).to_be_disabled()
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vDownloadConf')).to_be_disabled()
        expect(batch).to_have_value(proposal)
        expect(items).not_to_contain_text('Recorded appliance result')
        assert items.evaluate('el => el.scrollWidth <= el.clientWidth + 1'), label
        if expected:
            expect(at('#vTx')).to_have_text('PASS')
            expect(at('#vBack')).to_have_text('Verified')
            expect(at('#vRisk')).to_have_text('BLOCK')
            expect(items).to_contain_text('PLATFORM_RECOVERY')
            expect(items).to_contain_text(restored)
            expect(items).to_contain_text(scope)
            expect(items).to_contain_text(recorded)
            expect(items).to_contain_text('validation only on TMOS 17.5.1.6 build 0.0.25')
            expect(items).to_contain_text('All transactions were discarded')
            expect(items).to_contain_text('NTP stanza was empty' if 'sys ntp' in expected else
                                          'lab configuration omitted this stanza')
            expect(items).to_contain_text('did not verify your baseline, live rollback or service behavior')
            expect(at('#vReverse')).to_contain_text('restored the modeled configuration')
            assert at('#vScript').text_content() == expected, label
            # Only the diagnostic report may be saved. The fixture keeps it in memory.
            if fixture:
                body = page.evaluate('async()=>{await vSave.onclick();return downloads.pop().body}')
            else:
                with page.expect_download() as pending:
                    at('#vSave').click()
                file = pending.value
                assert file.failure() is None and received == [file]
                body = file.path().read_text(encoding='utf-8')
                file.delete()
                received.clear()
            assert page.evaluate("""([expected,body])=>{
              const report=JSON.parse(body),tx=report.tx;
              return report.sendable===false&&report.device===null&&tx.mode==='transaction'&&
                tx.strict===true&&tx.native_verified===false&&tx.applied===false&&
                tx.rollback_gate.verified===true&&tx.generated_rollback.native_verified===false&&
                tx.generated_rollback.matches_baseline===true&&tx.generated_rollback.command_count===1&&
                tx.generated_rollback.script===expected&&tx.change_report.decision==='BLOCK'&&
                tx.change_report.factors.some(f=>f.code==='PLATFORM_RECOVERY'&&f.points===80);
            }""", [expected, body]), label
        else:
            expect(at('#vBack')).to_have_text('Blocked')
            expect(at('#vScript')).to_be_empty()
            expect(items).not_to_contain_text(recorded)
            expect(items).not_to_contain_text(restored)
            if 'sslo' in proposal:
                expect(items).to_contain_text('SSLO provisioning held')
                expect(items).to_contain_text('Do not infer a disable command')
            else:
                expect(items).to_contain_text('Check the prior setting')
                expect(items).to_contain_text('Never infer missing values')
        # Disabled buttons and direct invocations must both refuse downloads.
        assert page.evaluate("""async()=>{
          await vSaveUndo.onclick();
          await vDownloadConf.onclick();
          return !Array.isArray(window.downloads)||downloads.length===0;
        }"""), label

    for module in ('asm', 'apm'):
        base = ('#TMSH-VERSION: 17.5.1.6\n'
                'sys global-settings { hostname lab.example.invalid }\n'
                f'sys provision {module} {{ level nominal }}\n'
                'sys provision ltm { level nominal }\n')
        for i, (key, populated, prior, forward) in enumerate(SETTINGS):
            reset = f'modify {key} {prior}\n'
            prefix = f'{module}-{i}-'
            explicit = base + f'{key} {{ {prior} }}\n'
            check(prefix + 'forward', explicit, forward.rstrip('\n'), reset, SCOPES[i])
            at('[data-v=vConfig]').click()
            batch.fill(forward + ' ')
            expect(items).to_be_empty()
            expect(at('#vScript')).to_be_empty()
            expect(at('#vSaveUndo')).to_be_disabled()
            check(prefix + 'reverse', base + f'{key} {{ {populated} }}\n', reset, forward, SCOPES[i])
            check(prefix + 'absent', base, forward)
            check(prefix + 'empty', base + f'{key} {{ }}\n', forward)

        ntp = 'sys ntp { servers none }\n'
        schedule = 'sys url-db download-schedule urldb { status true }\n'
        check(module + '-ambiguous', base + 'sys ntp { servers none servers none }\n', SETTINGS[0][-1])
        # Duplicate object headers are refused at file import, before transaction replay.
        at('[data-v=vConfig]').click()
        at('#vFile').set_input_files({'name': 'duplicate.conf', 'mimeType': 'text/plain',
                                     'buffer': (base + ntp + ntp).encode()})
        expect(at('#vBaseline')).to_contain_text('Choose a readable UTF-8 configuration')
        expect(items).to_be_empty()
        expect(at('#vScript')).to_be_empty()
        at('#vRun').click()
        expect(at('#vInputError')).to_contain_text('one explicit current stanza')
        expect(at('#vSaveUndo')).to_be_disabled()
        check(module + '-mixed', base + ntp + schedule, SETTINGS[0][-1] + SETTINGS[1][-1])
        check(module + '-edited', base + ntp, SETTINGS[0][-1].replace('time.', 'other.'))
        check(module + '-partial', base + 'analytics global-settings { offbox-protocol none }\n', SETTINGS[2][-1])
        check(module + '-sslo', base, 'modify sys provision sslo level nominal')
        check(module + '-disable', base + 'sys provision sslo { level nominal }\n',
              'modify sys provision sslo level none')

    assert not received
    assert not errors, errors
    page.close()
    print(width, 'passed both profiles, 12 explicit inverses, missing or ambiguous priors, edited and mixed commands, SSLO and download guards', flush=True)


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
