"""A clean modeled monitor inverse can still leave the virtual server untested."""
import json
import os
import subprocess
import sys
from functools import lru_cache
from http.server import ThreadingHTTPServer
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

TEST = Path(__file__).resolve().parent
fixture = run_path(str(TEST / 'rc91-component-browser.py'))
Assets, digest = fixture['Assets'], fixture['digest']
HEADING = 'Service risk · REVIEW · UNTESTED'


@lru_cache(maxsize=1)
def examples():
    # Select the originals independently of the two editor comparison paths.
    return json.loads(subprocess.check_output(['node', '--input-type=module', '-e', """
      import {monitorInputs,monitorVectors} from './test/rc91-monitor-vectors.mjs';
      import {selectCases} from './test/ve-corpus.mjs';
      const inputs=await monitorInputs(),vectors=await monitorVectors();
      const rows=inputs.map(({part,index,change,corrected},i)=>({
        id:part+'/'+index,change,alt:corrected,
        commands:vectors.slice(i*4,i*4+4).map(row=>row.commands.join('\\n'))
      }));
      const logging=selectCases('rc88-full-asm-5').slice(70,74).map(row=>row.text);
      process.stdout.write(JSON.stringify({rows,logging,negative:selectCases('rc88-full-asm-probes')[6].text}));
    """], cwd=TEST.parent))


def transactions(at, width, rows):
    at('[data-v=vConfig]').click()
    at('#vClear').click()
    at('#vFormat').select_option('tmsh')
    editor, items = at('#vBatch'), at('#vItems')

    def run(batch):
        at('[data-v=vConfig]').click()
        editor.fill(batch)
        expect(items).to_be_empty()
        at('#vRun').click()
        expect(at('#vRun')).to_be_enabled()
        expect(editor).to_have_value(batch)
        expect(at('#vSend')).to_be_disabled()
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vScript')).to_be_empty()

    # TMSH without a file always uses the same empty model. Split its 76
    # batches across the two widths, retaining each protocol on both.
    for row in rows[int(width >= 600)::2]:
        create, combined, corrected, corrected_combined = row['commands']
        run(create)
        expect(items).to_contain_text('Possible monitor timing warning')
        expect(items).to_contain_text('Acceptance is unconfirmed')
        expect(items).not_to_contain_text('predicts possible acceptance')
        expect(items).not_to_contain_text('Modeled removal only')
        expect(at('#vState')).to_have_text('Possible warning')
        expect(at('#vTx')).to_have_text('Unverified')
        run(corrected)
        expect(at('#vState')).to_have_text('Separate rollback required')
        expect(items).to_contain_text('01020036')
        expect(items).to_contain_text('predicts possible acceptance')
        expect(items).not_to_contain_text('Possible monitor timing warning')
        for batch in (combined, corrected_combined):
            run(batch)
            expect(at('#vState')).to_have_text('Separate rollback required')
            expect(at('#vInputError')).to_contain_text('separate transactions')
            expect(at('#vInputError')).to_contain_text('01020036')
            expect(at('#vInputError')).not_to_contain_text('these exact commands')
            expect(at('#vTx')).not_to_have_text('Rejected by MCPD')
            expect(items).to_be_empty()

    # No measured standalone create/delete refusal for HTTP or TCP.
    for kind in ('http', 'tcp'):
        obj = f'ltm monitor {kind} /Common/sample'
        run(f'create {obj} defaults-from /Common/{kind} interval 5 timeout 16\ndelete {obj}')
        expect(at('#vInputError')).not_to_contain_text('01020036')
        expect(at('#vState')).not_to_have_text('Separate rollback required')


def exercise(browser, origin, width):
    data = examples()
    origin = origin.rstrip('/') + '/'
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
    page.add_init_script("""window.merges=[];
      window.Worker=class extends Worker {
        constructor(url,...args){
          super(url,...args);
          if(new URL(url,location.href).pathname==='/offline-worker.js')
            this.addEventListener('message',({data})=>{if(data.mode==='merge')merges.push(data)});
        }
      };""")
    try:
        page.goto(origin)
        at = page.locator
        if not at('#verifyDialog').is_visible():
            at('#openVerify').click()
        at('#vFormat').select_option('merge')
        profile = 'asm,ltm' if width == 320 else 'apm,ltm'
        at('#vLabBaseline > summary').click()
        at('#vLabProfile').select_option(profile)
        at('#vUseLab').click()
        editor, items = at('#vMerge'), at('#vItems')
        compare = items.get_by_text('Compare a lab alternative', exact=True)
        box = compare.locator('..')
        action = box.get_by_role('button', name='Check alternative offline')

        def verify(text):
            at('[data-v=vConfig]').click()
            editor.fill(text)
            expect(items).to_be_empty()
            at('#vRun').click()
            expect(at('#vReview')).to_be_visible()
            expect(at('#vRun')).to_be_enabled()
            expect(items).not_to_contain_text('Verification stopped')

        for row in data['rows']:
            label, change, alt = row['id'], row['change'], row['alt']
            verify(change)
            expect(items).to_contain_text('Monitor timing warning')
            expect(items).to_contain_text('Modeled removal only')
            expect(items).to_contain_text('The timing warning still blocks rollback')
            expect(items).to_contain_text('No live removal was tested')
            expect(items).not_to_contain_text('Accepted by the lab VE')
            expect(items).not_to_contain_text('Rejected by MCPD')
            expect(items).to_contain_text('Both VEs warned about monitor timing' if label.startswith('2/')
                                          else 'Monitor timing comparison')
            compare.click()
            assert box.locator('pre').text_content() == alt, label
            expect(box).not_to_contain_text(HEADING)
            if label in ('2/162', 'cadence/17'):
                # A silent edit must invalidate even an already-visible offer.
                editor.evaluate("el=>el.value+=' '")
                action.click()
                expect(box).to_contain_text('The review changed')
                assert page.evaluate('merges.length') == 1
                editor.evaluate('el=>el.value=el.value.slice(0,-1)')
            action.click()
            expect(box).to_contain_text('The inverse restored the modeled baseline.')
            expect(box).to_contain_text(HEADING)
            expect(box).to_contain_text('No probe ran')
            expect(box).to_contain_text('The original proposal is unchanged.')
            original, corrected = page.evaluate('merges.splice(0)')
            for tx, proposal in ((original, change), (corrected, alt)):
                assert tx['change_report']['sha256']['proposal'] == digest(proposal), label
                assert tx['strict'] and not tx['native_verified']
            assert original['change_report']['decision'] == 'BLOCK' and not original['rollback_gate']['verified']
            note = original['monitor_removal']
            assert note['status'] == 'MODELED_REMOVAL_ONLY' and note['matches_baseline']
            assert not note['native_verified'] and not note['deployment_enabled']
            assert sorted(note['ordered_objects']) == sorted(c['object'] for c in original['changes'])
            assert 'script' not in note and 'script' not in original['generated_rollback']
            assert 'monitor_removal' not in corrected
            report = corrected['change_report']
            assert corrected['status'] == 'PASS' and corrected['rollback_gate']['verified']
            assert report['decision'] == 'REVIEW' and report['impact']['untested_virtuals'] == 1
            risk, = report['factors']
            assert risk['code'] == 'UNTESTED' and risk['points'] == 10
            expect(box).to_contain_text(risk['reason'])
            expect(box).to_contain_text(report['impact']['virtuals'][0])
            simulate=box.get_by_role('button', name='Simulate a client request')
            simulate.click()
            expect(box).to_contain_text('After the modeled rollback, no listener matched')
            expect(box).to_contain_text('Verify monitor health')
            replay, = page.evaluate('merges.splice(0)')
            assert replay['rollback_gate']['source'] == 'supplied'
            assert replay['flow']['after']['outcome'] == 'POOL'
            assert replay['flow']['rollback']['trace'] == replay['flow']['before']
            expect(box).to_contain_text(replay['flow']['after']['pool'])
            if label == '2/162':
                editor.evaluate("el=>el.value+=' '")
                simulate.click()
                expect(box).to_contain_text('Verify the current proposal again')
                assert page.evaluate('merges.length') == 0
                editor.evaluate('el=>el.value=el.value.slice(0,-1)')
            assert box.evaluate('el=>el.scrollWidth<=el.clientWidth+1'), label
            expect(editor).to_have_value(change)
            expect(at('#vLabProfile')).to_have_value(profile)
            expect(at('#vState')).to_have_text('Change blocked')
            expect(at('#vTx')).to_have_text('REVIEW')
            expect(at('#vRisk')).to_have_text('BLOCK')
            expect(at('#vBack')).to_have_text('Blocked')
            expect(at('#vNative')).to_have_text('Not run')
            expect(at('#vScript')).to_be_empty()
            for control in ('#vSend', '#vDownloadConf', '#vSaveUndo'):
                expect(at(control)).to_be_disabled()

        for change in data['logging']:
            verify(change)
            compare.click()
            action.click()
            box.get_by_role('button', name='Simulate a client request').click()
            expect(box).to_contain_text('Access behavior is unresolved')
            expect(box).not_to_contain_text('After the modeled rollback')
            expect(at('#vSend')).to_be_disabled()
            expect(at('#vSaveUndo')).to_be_disabled()
            expect(editor).to_have_value(change)
            page.evaluate('merges.splice(0)')

        # A rejected declaration can use the same accepted alternative. It
        # must not inherit the original timing warning or its specific panel.
        verify(data['negative'])
        compare.click()
        action.click()
        expect(box).to_contain_text('The original proposal is unchanged.')
        expect(items).not_to_contain_text('Monitor timing warning')
        expect(items).not_to_contain_text('Modeled removal only')
        expect(box).not_to_contain_text(HEADING)
        expect(box.get_by_role('button', name='Simulate a client request')).to_have_count(0)
        verify(data['rows'][0]['change'] + ' ')
        expect(compare).to_have_count(0)
        expect(items).not_to_contain_text('Monitor timing warning')
        expect(items).not_to_contain_text('Modeled removal only')
        expect(at('#vSaveUndo')).to_be_disabled()
        transactions(at, width, data['rows'])
        assert not errors, errors
        print(width, profile, 'passed 19 monitor comparisons, stale controls and linked TMSH checks', flush=True)
    finally:
        page.close()


if __name__ == '__main__':
    with sync_playwright() as p:
        chrome = p.chromium.launch(executable_path=os.environ['BROWSER'])
        if sys.argv[1:] == ['--installed']:
            exercise(chrome, 'http://127.0.0.1:8081', 320)
            exercise(chrome, 'http://localhost:8080', 1280)
        else:
            with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server:
                Thread(target=server.serve_forever, daemon=True).start()
                try:
                    for size in (320, 1280):
                        exercise(chrome, f'http://127.0.0.1:{server.server_port}', size)
                finally:
                    server.shutdown()
        chrome.close()
