"""Exercise RC.88 review paths in offline Chrome with the bundled WASM worker."""
import os
from collections import Counter
from http.server import ThreadingHTTPServer
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

Assets = run_path(str(Path(__file__).with_name('rc88-generator-browser.py')))['Assets']


def exercise(browser, origin, width):
    page = browser.new_page(viewport={'width': width, 'height': 850}, service_workers='block')
    page.set_default_timeout(8000)
    errors, workers, prompts = [], [], []
    page.on('pageerror', lambda error: errors.append(str(error)))
    page.on('worker', lambda worker: workers.append(worker.url))
    page.on('response', lambda r: errors.append(r.url) if r.status >= 400 else None)
    allow = True

    def local_only(route):
        if route.request.method == 'GET' and route.request.url.startswith(origin):
            return route.continue_()
        errors.append(route.request.url)
        route.abort()

    def confirm(dialog):
        prompts.append(dialog.type)
        if allow and dialog.type == 'confirm':
            dialog.accept()
        else:
            dialog.dismiss()

    page.route('**/*', local_only)
    page.on('dialog', confirm)
    page.goto(origin)
    at = page.locator
    config = at('[data-v=vConfig]')
    panel = at('#vReviewEditor')
    root = at('#vReviewDrafts')
    menu = at('#vReviewChoice')
    editor = at('#vMerge')
    items = at('#vItems')
    at('[data-v=vQualification]').click()
    expect(at('[data-pair-summary]')).to_contain_text('67 distinct inputs behind these 73 reviews')
    page.get_by_role('button', name='Show VE reviews').click()
    link = at('#vQualification [data-review-source]').first
    link.wait_for(state='attached')
    initial_source = link.get_attribute('data-review-source')
    link.locator('xpath=ancestor::details[1]/summary').first.click()
    link.click()
    expect(menu).to_have_value(initial_source)
    expect(at('#vFormat')).to_have_value('merge')
    expect(menu.locator('option')).to_have_count(73)
    groups = menu.locator('optgroup').evaluate_all('groups => groups.map(g => g.label)')
    assert groups == ['Service changes (47)', 'Module dependencies (16)',
                      'Directory credentials (3)', 'Current settings (7)'], groups
    records = page.evaluate("""async()=>{
      const {reviewOptions}=await import('/rc88-review-editor.mjs');
      const {generateServiceFix}=await import('/rc88-service-fixes.mjs');
      const result={};
      for(const e of await reviewOptions()){
        const fix=e.service?generateServiceFix(e.service.index):null;
        result[e.source]={group:e.group,profile:e.profile,template:e.template,
          fix,code:e.row.findings[0],findings:e.row.findings,undo:e.row.correction?.undo,
          prior:[e.row.status,e.row.verdict,e.row.rollback],setting:e.setting,base:e.row.platformExample?.base,
          control:e.row.recoveryControl?.example,modules:e.row.recoveryControl?.modules};
      }
      return result;
    }""")
    sources = menu.locator('option').evaluate_all('options=>options.map(o=>o.value)')
    assert len(set(sources)) == 73 and set(sources) == set(records)
    assert Counter(r['code'] for r in records.values() if r['fix'] and r['profile'] == 'asm,ltm') == {
        'MONITOR_ZERO': 2, 'POOL_PRIORITY_CAPACITY': 9, 'RATE_MASK_SCOPE': 18,
        'ASM_ASSOCIATION': 1, 'ASM_DISABLED': 1}
    inactive = {f'rc30-asm-services #{n}' for n in range(31, 50) if n % 5}
    assert {s for s, r in records.items() if r['fix'] and r['profile'] == 'asm,gtm,ltm'} == inactive
    assert all(records[s]['prior'] == ['ACCEPTED', 'REVIEW', 0] for s in inactive)
    assert all('ASM_ASSOCIATION' in records[s]['findings'] for s in inactive)
    assert sum('ASM_LOG_REVIEW' in records[s]['findings'] for s in inactive) == 8
    history = items.get_by_text('Inactive WAF policy · Rollback history', exact=True)
    counts = Counter()

    def button(label):
        return root.get_by_role('button', name=label, exact=True)

    def verify(action, proposal, profile, held=False, archived=True):
        before = len(workers)
        action.click()
        expect(at('#vReview')).to_be_visible()
        expect(at('#vRun')).to_be_enabled()
        assert origin + 'offline-worker.js' in workers[before:], source
        expect(editor).to_have_value(proposal)
        expect(at('#vBaseline')).to_contain_text(profile.upper().replace(',', ' + '))
        expect(at('#vSend')).to_be_disabled()
        expect(at('#vNative')).to_have_text('Not run')
        modeled = held and (profile == 'asm,ltm' or source in inactive)
        expect(at('#vTx')).to_have_text('REVIEW' if held and not modeled else 'PASS')
        expect(at('#vBack')).to_have_text('Blocked' if held and not modeled else 'Verified')
        if modeled:
            expect(at('#vRisk')).to_have_text('BLOCK')
            expect(items).to_contain_text('ASM_ASSOCIATION' if source in inactive else record['code'])
        if held and archived and source in inactive:
            expect(history).to_have_count(1)
            note = history.locator('..')
            expect(note).to_contain_text('archived offline check left rollback under review')
            expect(note).to_contain_text('restored the modeled baseline')
            expect(note).to_contain_text('ASM policy is inactive')
            expect(note).to_contain_text('did not test traffic or live rollback')
            assert ('Verify log delivery' in note.text_content()) == ('ASM_LOG_REVIEW' in record['findings'])
            assert ('blocking disabled' in note.text_content()) == (' blocking-mode disabled ' in proposal)
            assert note.evaluate('el=>el.scrollWidth<=el.clientWidth+1'), source
            assert at('#vScript').text_content() == record['undo']
            expect(items).not_to_contain_text('Rollback still required')
        else:
            expect(history).to_have_count(0)
        if archived:
            expect(items).to_contain_text('Accepted by the lab VE')
        else:
            expect(items).not_to_contain_text('Accepted by the lab VE')
        if held:
            expect(at('#vState')).to_have_text('Change blocked')
            expect(at('#vSaveUndo')).to_be_disabled()
            expect(at('#vDownloadConf')).to_be_disabled()
        else:
            expect(at('#vSaveUndo')).to_be_enabled()
            expect(at('#vDownloadConf')).to_be_enabled()
        config.click()
        expect(menu).to_have_value(source)

    historical = {'rc30-asm-services #31', 'rc30-asm-services #49'}
    mobile = historical | {'ltm-web #3', 'ltm-web #42', sources[0], sources[46], sources[47], sources[62], sources[63],
              've-verdicts #10', 've-verdicts #57', 've-enabled #25'}
    for source in sources:
        if width < 600 and source not in mobile:
            continue
        record = records[source]
        menu.select_option(source)
        expect(root).to_contain_text('Original profile')
        paired = root.locator('.reviewPair')
        expect(paired).to_have_count(1)
        paired.locator('summary').click()
        expect(paired).to_contain_text('ASM + LTM')
        expect(paired).to_contain_text('APM + LTM')
        expect(paired).to_contain_text('Validation only')
        expect(paired.locator('p')).to_have_count(3)
        paired.locator('summary').click()
        assert panel.evaluate('d=>d.scrollWidth<=d.clientWidth+1'), (width, source)
        counts[record['group']] += 1
        if source in historical or source in {'ltm-web #3', 'ltm-web #42', sources[0], sources[46], sources[47], sources[62]}:
            before = len(workers)
            previous = editor.input_value()
            summary = root.get_by_text('Compare rollback for the two examples', exact=True)
            summary.click()
            button('Rehearse example rollback').click()
            expect(root).to_contain_text('The original example remains blocked.')
            expect(root).to_contain_text('incomplete or incorrect undo attempts')
            if record['fix']:
                risk = 'ASM_ASSOCIATION' if source in inactive else record['code']
                expect(root).to_contain_text('traffic risk (' + risk + ')')
                expect(root).to_contain_text('Live rollback is unverified.')
            else:
                expect(root).to_contain_text('separate')
            assert len(workers) >= before + 5, (source, workers[before:])
            expect(editor).to_have_value(previous)
            assert panel.evaluate('d=>d.scrollWidth<=d.clientWidth+1'), (width, source)
            summary.click()
        if record['fix']:
            fix = record['fix']
            expect(root).to_contain_text(fix['reason'])
            verify(button('Check original'), fix['original'], record['profile'], held=True)
            if source == 'rc30-asm-services #49':
                editor.fill(fix['original'] + ' ')
                expect(history).to_have_count(0)
                at('#vRun').click()
                expect(at('#vReview')).to_be_visible()
                expect(history).to_have_count(0)
                expect(items).not_to_contain_text('Accepted by the lab VE')
                expect(at('#vState')).to_have_text('Change blocked')
                expect(at('#vSaveUndo')).to_be_disabled()
                config.click()
            verify(button('Check alternative'), fix['corrected'], record['profile'])
        elif record.get('setting'):
            row = record['setting']
            root.get_by_text('Check your current setting offline', exact=True).click()
            expect(root).to_contain_text(row['scope'])
            if not row['prior']:
                expect(root.locator('textarea')).to_have_count(0)
                expect(root.locator('button')).to_have_count(0)
                continue
            entry = root.locator('textarea')
            output = root.locator('[aria-live]')
            check = button('Check setting and inverse')
            entry.fill(record['base'])
            check.click()
            expect(output).to_contain_text('Change blocked')
            before = len(workers)
            entry.fill(record['base'] + row['prior'])
            check.click()
            if row['kind'] == 'sslo':
                expect(output).to_contain_text('Omit this setting')
                expect(output.locator('pre')).to_have_count(0)
            else:
                expect(output).to_contain_text('Modeled setting restored')
                expect(output.locator('pre')).to_have_count(2)
                expect(output.locator('pre').last).to_contain_text('modify ' + row['name'])
            assert origin + 'offline-worker.js' in workers[before:], source
            entry.fill('')
            expect(output).to_be_empty()
        elif record['template']:
            button('Check credential recovery requirements').click()
            expect(root).to_contain_text('cannot recover the original credential')
            expect(root.locator('input,textarea')).to_have_count(0)
            expect(root.locator('button')).to_have_count(1)
            expect(root.locator('li')).to_have_count(4)
        else:
            before = len(workers)
            button('Check provisioned alternative').click()
            expect(root).to_contain_text('still lacks verified recovery')
            assert len(workers) >= before + 3, (source, workers[before:])
            profile = record['modules']
            verify(root.get_by_role('button', name='Open '), record['control']['change'], profile,
                   archived=profile != 'apm,asm,ltm,swg')
        assert not errors, (source, errors)

    # A custom template is a new model run and never inherits the lab verdict.
    source = sources[0]
    menu.select_option(source)
    root.get_by_text('Customize the example', exact=True).click()
    name = root.get_by_label('Name prefix')
    name.fill('no/path')
    summary = root.get_by_text('Compare rollback for the two examples', exact=True)
    expect(summary).to_be_hidden()
    name.fill('qa')
    expect(summary).to_be_visible()
    name.fill('no/path')
    button('Check alternative').click()
    expect(root.locator('[role=status]')).to_contain_text('prefix')
    name.fill('shop')
    menu.select_option(sources[1])
    menu.select_option(source)
    expect(name).to_have_value('shop')
    expect(summary).to_be_hidden()
    old = editor.input_value()
    allow = False
    before = len(prompts)
    button('Check alternative').click()
    assert prompts[before:] == ['confirm']
    expect(editor).to_have_value(old)
    allow = True
    fix = records[source]['fix']
    verify(button('Check alternative'), fix['corrected'].replace('qa_', 'shop_'),
           records[source]['profile'], archived=False)
    assert set(prompts) == {'confirm'} and not errors, errors
    assert sum(counts.values()) == (73 if width >= 600 else len(mobile)), counts
    page.close()
    print(f'{width}px passed {dict(counts)} and changed draft isolation', flush=True)


if __name__ == '__main__':
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as pw:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            browser = pw.chromium.launch(executable_path=os.environ['BROWSER'])
            for width in (375, 1280):
                exercise(browser, f'http://127.0.0.1:{server.server_port}/', width)
            browser.close()
        finally:
            server.shutdown()
