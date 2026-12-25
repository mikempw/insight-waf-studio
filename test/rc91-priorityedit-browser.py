"""Bind the RC.49 priority replay to a fixed service without new network traffic."""
import hashlib
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
from runpy import run_path
from threading import Thread
from playwright.sync_api import expect, sync_playwright

fixtures = run_path(str(Path(__file__).with_name('rc91-matrix-browser.py')))
Assets, replace_draft = fixtures['Assets'], fixtures['replace_draft']


def check_staged(page, vectors, lab):
    at = page.locator
    items, config, editor = at('#vItems'), at('[data-v=vConfig]'), at('#vBatch')
    config.click()
    at('#vClear').click()
    batches = list(zip(vectors, *lab['reports'], strict=True))
    assert len(batches) == 56
    valid = {'\n'.join(r['commands']) for r, a, b in batches if a == b and a[1] == 'ACCEPTED'}
    for row, a, b in batches:
        assert row['id'] == a[0] == b[0] and a == b
        config.click()
        editor.fill('\n'.join(row['commands']))
        expect(items).to_be_empty()
        at('#vRun').click()
        expect(at('#vReview')).to_be_visible()
        expect(items).to_contain_text('Whole batch only')
        expect(items).not_to_contain_text('RC.49')
        expect(at('#vPriorityReview')).to_have_count(0)
        expect(at('#vSend')).to_be_disabled()
        expect(at('#vSaveUndo')).to_be_disabled()
        if a[1] == 'ACCEPTED':
            expect(items).to_contain_text('Both lab VEs accepted these commands')
            if row['id'].endswith('-wrong'):
                expect(items).to_contain_text('Incorrect undo')
            if row['id'].endswith('-fixed-monitor'):
                expect(items).to_contain_text('Do not apply the intermediate change separately')
            continue
        expect(at('#vState')).to_have_text('Change blocked')
        if a[1] == 'MCPD_REJECTED':
            expect(at('#vTx')).to_have_text('Rejected by MCPD')
            expect(items).to_contain_text(a[2])
        else:
            assert a[2] in ('9:SYNTAX', '9:ERROR')
            expect(items).to_contain_text('refused command 9 before submission to MCPD')
            expect(items).not_to_contain_text('Recorded MCPD result')
        items.get_by_text('Alternative accepted by both VEs', exact=True).click()
        corrected = items.locator('details pre').text_content()
        assert corrected in valid and corrected.splitlines()[:8] == row['commands'][:8]
        if row['id'].endswith('-missing-monitor'):
            assert len(corrected.splitlines()) == 8
            expect(items).to_contain_text('retains the original HTTP monitor')
        if row['id'].endswith('-negative-min'):
            assert corrected.endswith('min-active-members 2')
            expect(items).to_contain_text('Both priority groups can become active')
        if row['id'] == 'four-http-missing-monitor':
            replace_draft(page, items.get_by_role('button', name='Review tested alternative'), True)
            expect(editor).to_have_value(corrected)
            expect(items).to_contain_text('Both lab VEs accepted these commands')
            expect(at('#vPriorityReview')).to_have_count(0)
    config.click()
    editor.fill('\n'.join(vectors[1]['commands']).replace('qa_origin', 'qa_other'))
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(items).not_to_contain_text('Whole batch only')
    expect(items).not_to_contain_text('RC.49')
    expect(at('#vSend')).to_be_disabled()


def exercise(browser, origin, width):
    page = browser.new_page(viewport={'width': width, 'height': 850}, service_workers='block')
    page.set_default_timeout(8000)
    errors = []
    page.on('pageerror', lambda e: errors.append(str(e)))

    def local_only(route):
        req = route.request
        if req.method == 'GET' and req.url.startswith(origin.rstrip('/') + '/') and '?' not in req.url:
            return route.continue_()
        errors.append('Unexpected network request')
        route.abort()

    page.route('**/*', local_only)
    page.add_init_script("""window.Worker=class extends Worker{
        postMessage(m){
            if(m.flow&&window.breakTrace){
                const done=this.onmessage;
                window.breakTrace=false;
                this.onmessage=e=>{
                    e.data.flow.observations.after.final_2xx=true;
                    done(e);
                }
            }
            super.postMessage(m)
        }
    }""")
    page.goto(origin)
    at = page.locator
    config, editor, items = at('[data-v=vConfig]'), at('#vBatch'), at('#vItems')
    builder, choice, button = at('#vPriorityBuilder'), at('#vPriorityScenario'), at('#vPriorityRun')
    review, checks = at('#vPriorityReview'), at('#vPriorityChecks')
    at('#vFormat').select_option('merge')
    expect(builder).to_be_hidden()
    at('#vFormat').select_option('tmsh')
    at('#vPriorityBuilder > summary').click()
    expect(choice).to_have_value('normal')
    builder.get_by_text('Preview the synthetic service and undo', exact=True).click()
    vectors, draft = page.evaluate("""async ()=>{
      const api=await import('./rc91-priority-vectors.mjs');
      return [api.priorityVectors(),api.priorityEdit()];
    }""")
    assert builder.locator('pre').all_text_contents() == [draft['change'], draft['base'], draft['rollback']]
    assert builder.evaluate('el=>el.scrollWidth<=el.clientWidth+1')
    editor.fill('modify ltm pool /Common/current min-active-members 2')
    replace_draft(page, button, False)
    expect(editor).to_have_value('modify ltm pool /Common/current min-active-members 2')
    expect(at('#vBaseline')).to_contain_text('No baseline selected')
    history = json.loads(Path(__file__).with_name('rc49-traffic.json').read_bytes())
    lab = json.loads(Path(__file__).with_name('rc91-ve-priorityedit.json').read_bytes())
    assert lab['validationOnly'] and lab['unchanged'] and not lab['rollbackVerified']
    assert lab['profiles'] == ['asm,ltm', 'apm,ltm']
    assert hashlib.sha256(json.dumps(vectors, separators=(',', ':')).encode()).hexdigest() == lab['vectorDigest']

    def result(profile, stage):
        outcome, detail = {k: (state, code) for k, state, code in profile}['four-http-'+stage]
        return 'Accepted' if outcome == 'ACCEPTED' else 'Rejected · '+detail if outcome == 'MCPD_REJECTED' else 'Unconfirmed'

    for i, scenario in enumerate(('normal', 'fault')):
        config.click()
        choice.select_option(scenario)
        expect(review).to_have_count(0)
        if i:
            at('#vRun').click()
            expect(at('#vInputError')).to_contain_text('The recording changed')
            expect(items).to_be_empty()
        replace_draft(page, button, True)
        expect(at('#vReview')).to_be_visible()
        expect(editor).to_have_value(draft['change'])
        expect(at('#vBaseline')).to_contain_text('Synthetic HTTP priority service')
        expect(review).to_contain_text('RC.49')
        expect(review).to_contain_text('Capture time unavailable')
        expect(review).to_contain_text('Mixed startup')
        expect(items).to_contain_text('No current traffic or live rollback was verified')
        expect(at('#vBack')).to_have_text('Model only')
        expect(at('#vScript')).to_have_text(draft['rollback'])
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vSend')).to_be_disabled()
        if i:
            expect(at('#vState')).to_have_text('Change blocked')
            expect(at('#vRisk')).to_have_text('Recorded HTTP 503')
            expect(review).to_contain_text('Recorded failure')
            expect(review).to_contain_text('GET /rc49-health')
        else:
            expect(at('#vState')).to_have_text('Review needed')
            expect(review).not_to_contain_text('HTTP 503')
        cards = review.locator('ul > li')
        expect(cards).to_have_count(3)
        for j, (member, rank) in enumerate([('A', 10), ('B', 15), ('A', 10)]):
            expect(cards.nth(j)).to_contain_text(f'Modeled · {member} at priority {rank}')
            code = 503 if i and member == 'B' else 200
            expect(cards.nth(j)).to_contain_text(f'{member} · 16 HTTP {code}')
        review.get_by_text('All 9 rounds · 8 replies each', exact=True).click()
        rounds = review.locator('details').first.locator('li').all_text_contents()
        raw = history[i]['samples']
        assert len(rounds) == 9
        for text, row in zip(rounds, raw['BEFORE']+raw['CHANGED']+raw['REVERTED'], strict=True):
            for letter, member, code in [('A', 'A', 200), ('B', 'B', 200), ('X', 'B', 503)]:
                if letter in row:
                    assert f'{member} · {row.count(letter)} HTTP {code}' in text
        checks.locator('summary').click()
        expect(checks).to_contain_text('validated and discarded')
        for index, stage in enumerate(('setup', 'edit', 'inverse')):
            actual = checks.locator('li').nth(index).locator('p').all_text_contents()
            assert actual == [label+' · '+result(profile, stage) for label, profile in
                              zip(['ASM + LTM', 'APM + LTM'], lab['reports'], strict=True)]
        assert review.evaluate('el=>el.scrollWidth<=el.clientWidth+1')
        at('#vSave').click()
        report = page.evaluate('JSON.parse(window.downloads.at(-1).body)')
        assert not report['sendable'] and not report['tx'].get('flow')
        assert report['suppliedEdit']['verified'] and report['traffic']['failed'] is bool(i)
        assert report['traffic']['scenario'] == scenario and report['traffic']['source'] == 'RC.49'
        assert not report['traffic']['trafficVerified'] and not report['traffic']['deploymentEnabled']
    config.click()
    page.evaluate('window.breakTrace=true')
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(review).to_have_count(0)
    expect(at('#vState')).to_have_text('Change blocked')
    expect(at('#vScript')).to_be_empty()
    config.click()
    editor.fill(draft['change'].replace('priority-group 15', 'priority-group 16'))
    expect(items).to_be_empty()
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(review).to_have_count(0)
    expect(items).to_contain_text('No matching comparison')
    expect(items).not_to_contain_text('Recorded failure')
    expect(at('#vScript')).to_be_empty()
    expect(at('#vSend')).to_be_disabled()
    check_staged(page, vectors, lab)
    assert not errors, errors
    page.close()
    print(width, 'passed priority replay, startup, 503 retention, undo, guards and 56 command batches', flush=True)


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
